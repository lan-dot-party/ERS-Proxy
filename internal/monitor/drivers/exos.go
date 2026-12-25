package drivers

import (
	"context"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/lan-dot-party/ers-proxy/internal/monitor"
)

// EXOS covers Extreme Networks switches running ExtremeXOS or its successor
// Switch Engine, enterprise 1916. Verified on an X440G2-48p-10G4 with EXOS
// 33.4.1. Facts from the hardware:
//   - sysDescr is "ExtremeXOS (<model>) version <version> by …";
//   - ifIndex is slot*1000 + port, ifName always "slot:port", also on a
//     standalone switch, where the CLI and LLDP call the port just "48"
//     (lldpLocPortId); ifDescr is "<model> Port <port>";
//   - the management port is an ethernet interface named "Management" and not a
//     bridge port; VLANs and virtual routers are interfaces from 1000001;
//   - VLANs, tagging, PVID, duplex, LLDP, PoE and the MAC table are in the
//     standard MIBs. dot1qTpFdbTable is missing, dot1dTpFdbTable has no VLANs;
//   - there is no IEEE8023-LAG and a sharing group has no interface of its own:
//     extremePortLoadshare2Table lists the members under the master port;
//   - measured PoE power per port is only in EXTREME-POE-MIB.
type EXOS struct{}

// Name implements monitor.Driver.
func (EXOS) Name() string { return "exos" }

// Match implements monitor.Driver. The same universal hardware (enterprise
// 1916) also runs Fabric Engine, which is VOSS.
func (EXOS) Match(sys monitor.System) int {
	d := sys.Descr
	switch {
	case strings.Contains(d, "Fabric Engine") || strings.Contains(d, "VOSS"):
		return 0
	case strings.HasPrefix(d, "ExtremeXOS") || strings.Contains(d, "Switch Engine"):
		return 100
	case strings.HasPrefix(sys.ObjectID, "1.3.6.1.4.1.1916.2."):
		return 50
	}
	return 0
}

var (
	exosPortName = regexp.MustCompile(`^(?:(\d{1,3}):)?(\d{1,3})$`)
	exosDescr    = regexp.MustCompile(`^(.+?) Port \d+$`)
	exosSys      = regexp.MustCompile(`\(([^)]+)\) version (\S+)`)
)

// exosLocate returns slot and port of a front-panel port (0, 0 for others).
func exosLocate(p *monitor.Port) (slot, port int) {
	if m := exosPortName.FindStringSubmatch(strings.TrimSpace(p.Name)); m != nil {
		slot = 1
		if m[1] != "" {
			slot, _ = strconv.Atoi(m[1])
		}
		port, _ = strconv.Atoi(m[2])
		if slot > 0 && port > 0 {
			return slot, port
		}
	}
	return 0, 0
}

// exosStandalone reports whether the switch numbers its ports without a slot
// (lldpLocPortId "48", on a stack or chassis "1:48").
func exosStandalone(ctx context.Context, r monitor.Reader) bool {
	t, err := r.Columns(ctx, "lldpLocPortId")
	if err != nil {
		return false
	}
	plain := false
	for _, row := range t {
		id := row["lldpLocPortId"].String()
		if strings.Contains(id, ":") {
			return false
		}
		if _, err := strconv.Atoi(id); err == nil {
			plain = true
		}
	}
	return plain
}

// Collect implements monitor.Driver.
func (EXOS) Collect(ctx context.Context, r monitor.Reader) (*monitor.Snapshot, error) {
	standalone := exosStandalone(ctx, r)
	b, err := monitor.CollectBase(ctx, r, monitor.BaseOptions{
		Locate: func(p *monitor.Port) (int, int) {
			slot, port := exosLocate(p)
			if standalone && slot == 1 {
				p.Name = strconv.Itoa(port) // as in the CLI and in LLDP
			}
			return slot, port
		},
	})
	if err != nil {
		return nil, err
	}
	snap := b.Snap
	snap.Driver = "exos"
	for _, p := range snap.Ports {
		if p.Physical && p.Number == 0 { // the management port
			p.Physical, p.Unit = false, 0
		}
	}
	exosUnits(ctx, r, snap)
	if err := QBridge(ctx, r, b); err != nil {
		snap.Notes = append(snap.Notes, "VLANs: "+err.Error())
	}
	exosSharing(ctx, r, snap)
	exosPoEPower(ctx, r, snap)
	snap.SortPorts()
	return snap, nil
}

// exosUnits fills model, serial number and version per slot.
func exosUnits(ctx context.Context, r monitor.Reader, snap *monitor.Snapshot) {
	model, version := "", ""
	if m := exosSys.FindStringSubmatch(snap.System.Descr); m != nil {
		model, version = m[1], m[2]
	}
	units := map[int]*monitor.Unit{}
	for _, p := range snap.Ports {
		if !p.Physical {
			continue
		}
		u := units[p.Unit]
		if u == nil {
			u = &monitor.Unit{Number: p.Unit, Firmware: version}
			units[p.Unit] = u
		}
		if m := exosDescr.FindStringSubmatch(p.Descr); m != nil && u.Model == "" {
			u.Model = m[1]
		}
	}
	if t, err := r.Columns(ctx, "extremeSlotModuleSerialNumber"); err == nil {
		for idx, row := range t {
			id := monitor.Ints(idx)
			// "800618-00-18 1915N-42198": part number, serial number
			f := strings.Fields(row["extremeSlotModuleSerialNumber"].String())
			if len(id) == 1 && len(f) > 0 && units[id[0]] != nil {
				units[id[0]].Serial = f[len(f)-1]
			}
		}
	}
	snap.Units = nil
	for _, u := range units {
		if u.Model == "" {
			u.Model = model
		}
		snap.Units = append(snap.Units, *u)
	}
	sort.Slice(snap.Units, func(i, j int) bool { return snap.Units[i].Number < snap.Units[j].Number })
}

// exosSharing marks the members of sharing groups (link aggregation). The
// master port stands for the group: EXOS lists only it in VLANs and in the MAC
// table, so the other members take over its VLANs.
func exosSharing(ctx context.Context, r monitor.Reader, snap *monitor.Snapshot) {
	t, err := r.Columns(ctx, "extremePortLoadshare2Status")
	if err != nil {
		return
	}
	found := false
	for idx := range t {
		id := monitor.Ints(idx) // master ifIndex, member ifIndex
		if len(id) != 2 {
			continue
		}
		master, member := snap.Port(id[0]), snap.Port(id[1])
		if master == nil || member == nil {
			continue
		}
		found = true
		for _, p := range []*monitor.Port{master, member} {
			p.LAG, p.LAGName = master.IfIndex, "LAG "+master.Name
		}
		if member != master && len(member.Untagged)+len(member.Tagged) == 0 {
			member.PVID = master.PVID
			member.Untagged = append([]int(nil), master.Untagged...)
			member.Tagged = append([]int(nil), master.Tagged...)
			monitor.SetMode(member)
		}
	}
	if found {
		snap.Notes = append(snap.Notes, "sharing groups (LAG) on EXOS are read as documented in EXTREME-PORT-MIB; not verified on hardware yet")
	}
}

// exosPoEPower adds the measured power of the ports that deliver PoE.
func exosPoEPower(ctx context.Context, r monitor.Reader, snap *monitor.Snapshot) {
	if snap.PoE == nil {
		return
	}
	t, err := r.Columns(ctx, "extremePethPortMeasuredPower")
	if err != nil {
		return
	}
	for idx, row := range t {
		id := monitor.Ints(idx) // slot, port
		mw, ok := row["extremePethPortMeasuredPower"].AsInt()
		if len(id) != 2 || !ok || mw <= 0 {
			continue
		}
		for _, p := range snap.Ports {
			if p.Physical && p.Unit == id[0] && p.Number == id[1] && p.PoE != nil && p.PoE.Status == "delivering" {
				p.PoE.PowerMW = mw
			}
		}
	}
}
