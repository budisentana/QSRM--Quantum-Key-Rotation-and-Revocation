package controlplane

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
	"os"

	"github.com/budisentana/qsrm/epoch"
)

// store is an append-only log of records: a type byte, a 4-byte big-endian
// length and the payload. 'P' is an accepted entry, 'E' a closed epoch. It
// is never compacted (prototype): a heartbeat per second with ML-DSA-65
// grows it by about 290 MB a day.
type store struct {
	f    *os.File
	sync bool
}

const maxRecord = 64 << 20

// openStore replays the log through the callbacks and cuts off a torn last
// record.
func openStore(path string, sync bool, onEpoch func(*epoch.Epoch) error, onEntry func(epoch.Entry)) (*store, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	fail := func(err error) (*store, error) { f.Close(); return nil, err }
	r := bufio.NewReader(f)
	var good int64
	for {
		var h [5]byte
		_, err := io.ReadFull(r, h[:])
		n := binary.BigEndian.Uint32(h[1:])
		var b []byte
		if err == nil {
			if n > maxRecord {
				return fail(errors.New("controlplane: store: bad record length"))
			}
			b = make([]byte, n)
			_, err = io.ReadFull(r, b)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return fail(err)
		}
		switch h[0] {
		case 'E':
			e, err := epoch.Unmarshal(b)
			if err == nil {
				err = onEpoch(e)
			}
			if err != nil {
				return fail(err)
			}
		case 'P':
			if len(b) < 9 {
				return fail(errors.New("controlplane: store: bad entry"))
			}
			onEntry(epoch.Entry{Type: epoch.Type(b[0]), NotAfter: binary.BigEndian.Uint64(b[1:]), ID: b[9:]})
		default:
			return fail(errors.New("controlplane: store: unknown record"))
		}
		good += int64(5 + len(b))
	}
	if err := f.Truncate(good); err != nil {
		return fail(err)
	}
	if _, err := f.Seek(good, io.SeekStart); err != nil {
		return fail(err)
	}
	return &store{f, sync}, nil
}

func (s *store) write(kind byte, b []byte) error {
	rec := append(binary.BigEndian.AppendUint32([]byte{kind}, uint32(len(b))), b...)
	if _, err := s.f.Write(rec); err != nil {
		return err
	}
	if s.sync {
		return s.f.Sync()
	}
	return nil
}

func (s *store) epoch(e *epoch.Epoch) error { return s.write('E', e.Marshal()) }

func (s *store) entry(e epoch.Entry) error {
	b := binary.BigEndian.AppendUint64([]byte{byte(e.Type)}, e.NotAfter)
	return s.write('P', append(b, e.ID...))
}

func (s *store) close() { s.f.Close() }
