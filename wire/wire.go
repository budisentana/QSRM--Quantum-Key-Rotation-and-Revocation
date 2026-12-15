// Package wire converts between the epoch package's types and their
// protobuf messages.
package wire

import (
	"errors"

	"github.com/budisentana/qsrm/epoch"
	"github.com/budisentana/qsrm/qsrmpb"
)

// MaxMsg bounds received messages: a snapshot of 100,000 entries is larger
// than gRPC's 4 MB default.
const MaxMsg = 64 << 20

var errBad = errors.New("wire: malformed message")

func EntryToProto(e epoch.Entry) *qsrmpb.Entry {
	return &qsrmpb.Entry{Type: uint32(e.Type), Id: e.ID, NotAfter: e.NotAfter}
}

// EntryFromProto does not check that the type is known; it only rejects
// values that do not fit the encoding.
func EntryFromProto(p *qsrmpb.Entry) (epoch.Entry, error) {
	if p.GetType() > 0xff {
		return epoch.Entry{}, errBad
	}
	return epoch.Entry{Type: epoch.Type(p.GetType()), ID: p.GetId(), NotAfter: p.GetNotAfter()}, nil
}

func entriesToProto(es []epoch.Entry) []*qsrmpb.Entry {
	out := make([]*qsrmpb.Entry, len(es))
	for i, e := range es {
		out[i] = EntryToProto(e)
	}
	return out
}

func EntriesFromProto(ps []*qsrmpb.Entry) ([]epoch.Entry, error) {
	out := make([]epoch.Entry, len(ps))
	for i, p := range ps {
		var err error
		if out[i], err = EntryFromProto(p); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func EpochToProto(e *epoch.Epoch) *qsrmpb.Epoch {
	return &qsrmpb.Epoch{Epoch: e.Number, Prev: e.Prev[:], IssuedAt: e.IssuedAt,
		Entries: entriesToProto(e.Entries), SignerKid: e.SignerKID, SigAlg: e.SigAlg, Sig: e.Sig}
}

func EpochFromProto(p *qsrmpb.Epoch) (*epoch.Epoch, error) {
	es, err := EntriesFromProto(p.GetEntries())
	if err != nil || len(p.GetPrev()) != 32 {
		return nil, errBad
	}
	return &epoch.Epoch{Number: p.GetEpoch(), Prev: [32]byte(p.GetPrev()), IssuedAt: p.GetIssuedAt(),
		Entries: es, SignerKID: p.GetSignerKid(), SigAlg: p.GetSigAlg(), Sig: p.GetSig()}, nil
}

func SnapshotToProto(s *epoch.Snapshot) *qsrmpb.SnapshotMsg {
	return &qsrmpb.SnapshotMsg{Epoch: s.Number, EpochHash: s.EpochHash[:],
		Entries: entriesToProto(s.Entries), SignerKid: s.SignerKID, SigAlg: s.SigAlg, Sig: s.Sig}
}

func SnapshotFromProto(p *qsrmpb.SnapshotMsg) (*epoch.Snapshot, error) {
	es, err := EntriesFromProto(p.GetEntries())
	if err != nil || len(p.GetEpochHash()) != 32 {
		return nil, errBad
	}
	return &epoch.Snapshot{Number: p.GetEpoch(), EpochHash: [32]byte(p.GetEpochHash()),
		Entries: es, SignerKID: p.GetSignerKid(), SigAlg: p.GetSigAlg(), Sig: p.GetSig()}, nil
}
