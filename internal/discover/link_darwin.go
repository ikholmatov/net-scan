package discover

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"

	"gitlab.com/ikholmatov/net-scan/internal/netif"
)

// bpfLink is a raw Ethernet endpoint on a /dev/bpf device, filtered to ARP.
type bpfLink struct {
	fd int

	mu       sync.Mutex
	deadline time.Time
	buf      []byte
	pending  []byte // unread packets from the last read()
}

// OpenLink opens a BPF device bound to ifc. It fails with a permission error
// unless running as root (or with ChmodBPF-style group access to /dev/bpf*).
func OpenLink(ifc netif.Iface) (LinkConn, error) {
	fd, err := openBPF()
	if err != nil {
		return nil, err
	}
	l := &bpfLink{fd: fd}
	if err := l.configure(ifc.Name); err != nil {
		unix.Close(fd)
		return nil, err
	}
	return l, nil
}

func openBPF() (int, error) {
	var firstErr error
	for i := 0; i < 256; i++ {
		fd, err := unix.Open(fmt.Sprintf("/dev/bpf%d", i), unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err == nil {
			return fd, nil
		}
		if errors.Is(err, unix.EBUSY) {
			continue
		}
		if firstErr == nil {
			firstErr = err
		}
		if errors.Is(err, unix.ENOENT) {
			break
		}
		if errors.Is(err, unix.EACCES) || errors.Is(err, unix.EPERM) {
			return -1, &os.PathError{Op: "open", Path: "/dev/bpf*", Err: err}
		}
	}
	if firstErr == nil {
		firstErr = errors.New("all /dev/bpf devices busy")
	}
	return -1, firstErr
}

func ioctlPtr(fd int, req uint, p unsafe.Pointer) error {
	// x/sys/unix has no exported helper for struct-pointer BPF ioctls
	// (BIOCSETIF/BIOCSETF/BIOCSRTIMEOUT); the raw syscall is routed through
	// libSystem by the Go runtime on darwin.
	//nolint:staticcheck // SA1019: no non-deprecated alternative for these ioctls
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), uintptr(req), uintptr(p)); e != 0 {
		return e
	}
	return nil
}

func (l *bpfLink) configure(name string) error {
	if err := unix.IoctlSetPointerInt(l.fd, unix.BIOCSBLEN, 1<<20); err != nil {
		return fmt.Errorf("BIOCSBLEN: %w", err)
	}
	var ifr [32]byte
	copy(ifr[:unix.IFNAMSIZ-1], name)
	if err := ioctlPtr(l.fd, unix.BIOCSETIF, unsafe.Pointer(&ifr[0])); err != nil {
		return fmt.Errorf("BIOCSETIF %s: %w", name, err)
	}
	for _, req := range []uint{unix.BIOCIMMEDIATE, unix.BIOCSHDRCMPLT} {
		if err := unix.IoctlSetPointerInt(l.fd, req, 1); err != nil {
			return fmt.Errorf("bpf ioctl %#x: %w", req, err)
		}
	}
	if err := unix.IoctlSetPointerInt(l.fd, unix.BIOCSSEESENT, 0); err != nil {
		return fmt.Errorf("BIOCSSEESENT: %w", err)
	}
	tv := unix.Timeval{Usec: int32(recvPoll / time.Microsecond)}
	if err := ioctlPtr(l.fd, unix.BIOCSRTIMEOUT, unsafe.Pointer(&tv)); err != nil {
		return fmt.Errorf("BIOCSRTIMEOUT: %w", err)
	}
	if err := l.setARPFilter(); err != nil {
		return err
	}
	blen, err := unix.IoctlGetInt(l.fd, unix.BIOCGBLEN)
	if err != nil {
		return fmt.Errorf("BIOCGBLEN: %w", err)
	}
	l.buf = make([]byte, blen)
	return nil
}

func (l *bpfLink) setARPFilter() error {
	raw, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0806, SkipFalse: 1},
		bpf.RetConstant{Val: 0xffff},
		bpf.RetConstant{Val: 0},
	})
	if err != nil {
		return err
	}
	insns := make([]unix.BpfInsn, len(raw))
	for i, r := range raw {
		insns[i] = unix.BpfInsn{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	prog := unix.BpfProgram{Len: uint32(len(insns)), Insns: &insns[0]}
	if err := ioctlPtr(l.fd, unix.BIOCSETF, unsafe.Pointer(&prog)); err != nil {
		return fmt.Errorf("BIOCSETF: %w", err)
	}
	return nil
}

func (l *bpfLink) WriteFrame(b []byte) error {
	_, err := unix.Write(l.fd, b)
	return err
}

func (l *bpfLink) SetReadDeadline(t time.Time) error {
	l.mu.Lock()
	l.deadline = t
	l.mu.Unlock()
	return nil
}

// ReadFrame returns one captured frame. A read() may return several
// bpf_hdr-prefixed packets; they are handed out one per call.
func (l *bpfLink) ReadFrame(out []byte) (int, error) {
	for {
		if f, ok := l.nextPending(); ok {
			return copy(out, f), nil
		}
		l.mu.Lock()
		dl := l.deadline
		l.mu.Unlock()
		if !dl.IsZero() && time.Now().After(dl) {
			return 0, os.ErrDeadlineExceeded
		}
		n, err := unix.Read(l.fd, l.buf) // returns 0 after BIOCSRTIMEOUT
		if err != nil {
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			return 0, err
		}
		l.pending = l.buf[:n]
	}
}

// bpf_hdr on darwin: timeval32 (8) | caplen u32 | datalen u32 | hdrlen u16.
func (l *bpfLink) nextPending() ([]byte, bool) {
	p := l.pending
	if len(p) < 18 {
		l.pending = nil
		return nil, false
	}
	caplen := int(binary.NativeEndian.Uint32(p[8:12]))
	hdrlen := int(binary.NativeEndian.Uint16(p[16:18]))
	end := hdrlen + caplen
	if end > len(p) {
		l.pending = nil
		return nil, false
	}
	frame := p[hdrlen:end]
	next := (end + 3) &^ 3 // BPF_WORDALIGN
	if next >= len(p) {
		l.pending = nil
	} else {
		l.pending = p[next:]
	}
	return frame, true
}

func (l *bpfLink) Close() error { return unix.Close(l.fd) }
