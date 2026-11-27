package wg

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

const maxPacketSlabSize = 2048

// ObfsBind wraps a standard WireGuard conn.Bind with lightweight Anti-DPI header masking
// and pre-handshake random junk packets. When obfsKey is empty, NewObfsBind returns the
// standard unmasked conn.NewDefaultBind() with zero overhead.
type ObfsBind struct {
	inner   conn.Bind
	mask    [32]byte
	bufPool sync.Pool
}

// NewObfsBind returns an Anti-DPI ObfsBind when obfsKey is non-empty, or conn.NewDefaultBind() otherwise.
func NewObfsBind(obfsKey string) conn.Bind {
	trimmed := strings.TrimSpace(obfsKey)
	if trimmed == "" {
		return conn.NewDefaultBind()
	}
	return NewObfsBindWithInner(conn.NewDefaultBind(), trimmed)
}

// NewObfsBindWithInner wraps an arbitrary conn.Bind (useful for testing and custom transports).
func NewObfsBindWithInner(inner conn.Bind, obfsKey string) *ObfsBind {
	sum := sha256.Sum256([]byte("VortuVPN-Obfs-v1:" + strings.TrimSpace(obfsKey)))
	return &ObfsBind{
		inner: inner,
		mask:  sum,
		bufPool: sync.Pool{
			New: func() any {
				b := make([]byte, maxPacketSlabSize)
				return &b
			},
		},
	}
}

func (b *ObfsBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	fns, actualPort, err := b.inner.Open(port)
	if err != nil {
		return nil, 0, err
	}
	wrapped := make([]conn.ReceiveFunc, len(fns))
	for i, fn := range fns {
		origFn := fn
		wrapped[i] = func(packets [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
			n, err := origFn(packets, sizes, eps)
			if err != nil {
				return n, err
			}
			for j := 0; j < n; j++ {
				sz := sizes[j]
				if sz <= 0 {
					continue
				}
				b.xorMask(packets[j][:sz])
				if !looksLikeWireGuardPacket(packets[j][:sz]) {
					// Silently drop decoy/junk packets or unauthenticated noise
					sizes[j] = 0
				}
			}
			return n, nil
		}
	}
	return wrapped, actualPort, nil
}

func (b *ObfsBind) Close() error                                { return b.inner.Close() }
func (b *ObfsBind) SetMark(mark uint32) error                   { return b.inner.SetMark(mark) }
func (b *ObfsBind) ParseEndpoint(s string) (conn.Endpoint, error) { return b.inner.ParseEndpoint(s) }
func (b *ObfsBind) BatchSize() int                              { return b.inner.BatchSize() }

func (b *ObfsBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	if len(bufs) == 0 {
		return nil
	}

	// Detect WireGuard Handshake Initiation (type=1, reserved=0,0,0, len=148)
	// and emit 2 decoy junk packets first to disrupt stateful DPI size heuristics.
	for _, buf := range bufs {
		if len(buf) == 148 && buf[0] == 1 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0 {
			b.sendJunkBurst(ep)
			break
		}
	}

	// Stack-allocated batch slice avoids heap allocations for standard batches (<=128).
	var stackMasked [128][]byte
	var masked [][]byte
	if len(bufs) <= len(stackMasked) {
		masked = stackMasked[:len(bufs)]
	} else {
		masked = make([][]byte, len(bufs))
	}

	var stackSlabs [128]*[]byte
	var rentedSlabs []*[]byte
	if len(bufs) <= len(stackSlabs) {
		rentedSlabs = stackSlabs[:0]
	} else {
		rentedSlabs = make([]*[]byte, 0, len(bufs))
	}

	defer func() {
		for _, slab := range rentedSlabs {
			b.bufPool.Put(slab)
		}
	}()

	for i, buf := range bufs {
		var dst []byte
		if len(buf) <= maxPacketSlabSize {
			slabPtr := b.bufPool.Get().(*[]byte)
			rentedSlabs = append(rentedSlabs, slabPtr)
			dst = (*slabPtr)[:len(buf)]
		} else {
			dst = make([]byte, len(buf))
		}
		copy(dst, buf)
		b.xorMask(dst)
		masked[i] = dst
	}
	return b.inner.Send(masked, ep)
}

func (b *ObfsBind) sendJunkBurst(ep conn.Endpoint) {
	var lenRand [2]byte
	_, _ = rand.Read(lenRand[:])
	junk1 := make([]byte, 23+int(lenRand[0]%37))
	junk2 := make([]byte, 31+int(lenRand[1]%43))
	_, _ = rand.Read(junk1)
	_, _ = rand.Read(junk2)
	// Ensure masked junk doesn't accidentally decode into a valid WG packet header
	junk1[0] ^= 0xFF
	junk2[0] ^= 0xFF
	_ = b.inner.Send([][]byte{junk1, junk2}, ep)
}

func (b *ObfsBind) xorMask(pkt []byte) {
	limit := len(pkt)
	if limit > len(b.mask) {
		limit = len(b.mask)
	}
	for i := 0; i < limit; i++ {
		pkt[i] ^= b.mask[i]
	}
}

func looksLikeWireGuardPacket(pkt []byte) bool {
	if len(pkt) < 32 {
		return false
	}
	msgType := binary.LittleEndian.Uint32(pkt[:4])
	switch msgType {
	case 1:
		return len(pkt) == 148
	case 2:
		return len(pkt) == 92
	case 3:
		return len(pkt) == 64
	case 4:
		return len(pkt) >= 32
	default:
		return false
	}
}
