package core

import (
	"context"
	"net"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/aperryman99/opnrmm/internal/protocol"
	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	gnet "github.com/shirou/gopsutil/v4/net"
	"github.com/shirou/gopsutil/v4/process"
)

// pseudo filesystems we never report as disks
var skipFS = map[string]bool{"tmpfs": true, "devtmpfs": true, "squashfs": true, "overlay": true, "proc": true, "sysfs": true,
	"devfs": true, "autofs": true, "nullfs": true, "cgroup": true, "cgroup2": true, "fuse.lxcfs": true, "efivarfs": true, "tracefs": true,
	"debugfs": true, "securityfs": true, "pstore": true, "bpf": true, "mqueue": true, "hugetlbfs": true, "configfs": true, "fusectl": true,
	"binfmt_misc": true, "ramfs": true, "nsfs": true, "rpc_pipefs": true}

func disks(ctx context.Context) []protocol.Disk {
	parts, _ := disk.PartitionsWithContext(ctx, false)
	out := []protocol.Disk{}
	seen := map[string]bool{}
	for _, p := range parts {
		if skipFS[p.Fstype] || seen[p.Mountpoint] {
			continue
		}
		// macOS: skip the many APFS system sub-volumes, keep / and /System/Volumes/Data
		if runtime.GOOS == "darwin" && strings.HasPrefix(p.Mountpoint, "/System/Volumes/") && p.Mountpoint != "/System/Volumes/Data" {
			continue
		}
		u, err := disk.UsageWithContext(ctx, p.Mountpoint)
		if err != nil || u.Total == 0 {
			continue
		}
		seen[p.Mountpoint] = true
		out = append(out, protocol.Disk{Mount: p.Mountpoint, FSType: p.Fstype, Total: u.Total, Used: u.Used, Percent: u.UsedPercent})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Mount < out[j].Mount })
	return out
}

// CollectInventory gathers static device information.
func CollectInventory(ctx context.Context) protocol.Inventory {
	inv := protocol.Inventory{OS: runtime.GOOS, Arch: runtime.GOARCH}
	if hi, err := host.InfoWithContext(ctx); err == nil {
		inv.Hostname, inv.Platform, inv.PlatformVersion, inv.KernelVersion, inv.BootTime = hi.Hostname, hi.Platform, hi.PlatformVersion, hi.KernelVersion, hi.BootTime
	}
	if ci, err := cpu.InfoWithContext(ctx); err == nil && len(ci) > 0 {
		inv.CPUModel = strings.TrimSpace(ci[0].ModelName)
	}
	if n, err := cpu.CountsWithContext(ctx, true); err == nil {
		inv.CPUCores = n
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		inv.MemoryTotal = vm.Total
	}
	if ifs, err := net.Interfaces(); err == nil {
		for _, i := range ifs {
			if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
				continue
			}
			addrs, _ := i.Addrs()
			for _, a := range addrs {
				if ipn, ok := a.(*net.IPNet); ok && !ipn.IP.IsLinkLocalUnicast() {
					inv.IPAddresses = append(inv.IPAddresses, ipn.IP.String())
				}
			}
			if len(i.HardwareAddr) > 0 {
				inv.MACAddresses = append(inv.MACAddresses, i.HardwareAddr.String())
			}
		}
	}
	inv.Disks = disks(ctx)
	if us, err := host.UsersWithContext(ctx); err == nil {
		seen := map[string]bool{}
		for _, u := range us {
			if u.User != "" && !seen[u.User] {
				seen[u.User] = true
				inv.LoggedInUsers = append(inv.LoggedInUsers, u.User)
			}
		}
	}
	return inv
}

// CollectMetrics samples utilisation. It blocks for about one second to measure CPU.
func CollectMetrics(ctx context.Context) protocol.Metrics {
	var m protocol.Metrics
	if p, err := cpu.PercentWithContext(ctx, time.Second, false); err == nil && len(p) > 0 {
		m.CPUPercent = p[0]
	}
	if vm, err := mem.VirtualMemoryWithContext(ctx); err == nil {
		m.MemPercent, m.MemUsed = vm.UsedPercent, vm.Used
	}
	for _, d := range disks(ctx) {
		if d.Percent > m.DiskPercent {
			m.DiskPercent = d.Percent
		}
	}
	if up, err := host.UptimeWithContext(ctx); err == nil {
		m.Uptime = up
	}
	if pids, err := process.PidsWithContext(ctx); err == nil {
		m.ProcCount = len(pids)
	}
	if io, err := gnet.IOCountersWithContext(ctx, false); err == nil && len(io) > 0 {
		m.NetSent, m.NetRecv = io[0].BytesSent, io[0].BytesRecv
	}
	return m
}

// ListProcesses returns running processes sorted by memory use.
func ListProcesses(ctx context.Context) ([]protocol.Process, error) {
	procs, err := process.ProcessesWithContext(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]protocol.Process, 0, len(procs))
	for _, p := range procs {
		name, err := p.NameWithContext(ctx)
		if err != nil {
			continue
		}
		e := protocol.Process{PID: p.Pid, Name: name}
		e.User, _ = p.UsernameWithContext(ctx)
		e.CPUPercent, _ = p.CPUPercentWithContext(ctx)
		if mi, err := p.MemoryInfoWithContext(ctx); err == nil {
			e.MemRSS = mi.RSS
		}
		if c, err := p.CmdlineWithContext(ctx); err == nil {
			if len(c) > 300 {
				c = c[:300]
			}
			e.Cmdline = c
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].MemRSS > out[j].MemRSS })
	return out, nil
}

// KillProcess terminates a process by PID.
func KillProcess(ctx context.Context, pid int32) error {
	p, err := process.NewProcessWithContext(ctx, pid)
	if err != nil {
		return err
	}
	return p.KillWithContext(ctx)
}
