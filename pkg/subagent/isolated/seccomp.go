package isolated

import (
	"encoding/binary"
	"fmt"
	"slices"
	"syscall"

	"github.com/peter061112/gag/pkg/spi"
)

// Linux namespace clone flags and seccomp constants (portable across architectures).
const (
	CloneNewNS   uintptr = 0x00020000
	CloneNewUTS  uintptr = 0x04000000
	CloneNewIPC  uintptr = 0x08000000
	CloneNewUser uintptr = 0x10000000
	CloneNewPID  uintptr = 0x20000000
	CloneNewNet  uintptr = 0x40000000

	SeccompFilterFlagTSYNC uint32 = 1 << 0
	SeccompRetKillProcess  uint32 = 0x80000000
	SeccompRetErrno        uint32 = 0x00050000
	SeccompRetAllow        uint32 = 0x7fff0000

	AuditArchX86_64  uint32 = 0xc000003e
	AuditArchAArch64 uint32 = 0xc00000b7

	// Socket domains & types matching Linux UAPI.
	afUnix    uint32 = 1
	afInet    uint32 = 2
	afInet6   uint32 = 10
	afPacket  uint32 = 17
	sockStrm  uint32 = 1
	sockDgram uint32 = 2
	sockRaw   uint32 = 3
	sockMask  uint32 = 0x0f

	// Classic BPF opcodes.
	bpfLD  uint16 = 0x00
	bpfALU uint16 = 0x04
	bpfJMP uint16 = 0x05
	bpfRET uint16 = 0x06
	bpfW   uint16 = 0x00
	bpfABS uint16 = 0x20
	bpfK   uint16 = 0x00
	bpfAND uint16 = 0x50
	bpfJEQ uint16 = 0x10

	// struct seccomp_data offsets.
	offNR   uint32 = 0
	offArch uint32 = 4
	offArg0 uint32 = 16
	offArg1 uint32 = 24
)

// DefaultHiddenHostPaths lists generic open-source host credential paths that
// pivot_root / Seatbelt always hide from isolated sandboxes (zero internal paths).
var DefaultHiddenHostPaths = []string{
	"$HOME",
	"$HOME/.ssh",
	"$HOME/.aws",
	"$HOME/.kube",
	"$HOME/.gnupg",
	"$HOME/.secrets-fixture",
}

// LinuxNamespaceSpec declares the Linux namespace, pivot_root, tmpfs, and network
// isolation topology applied to an isolated subagent process.
type LinuxNamespaceSpec struct {
	Enabled               bool              `json:"enabled"`
	CloneFlags            uintptr           `json:"clone_flags"`
	EnableLoopbackOnly    bool              `json:"enable_loopback_only"`
	NetworkPolicy         spi.NetworkPolicy `json:"network_policy"`
	AllowLocalProxyBridge bool              `json:"allow_local_proxy_bridge"`
	ProxySocketPath       string            `json:"proxy_socket_path,omitempty"`
	PivotRootReadOnly     bool              `json:"pivot_root_read_only"`
	WorkspaceBindPath     string            `json:"workspace_bind_path"`
	TmpfsMounts           []TmpfsMountSpec  `json:"tmpfs_mounts"`
	HiddenHostPaths       []string          `json:"hidden_host_paths"`
	NoNewPrivs            bool              `json:"no_new_privs"`
	SeccompTSYNC          bool              `json:"seccomp_tsync"`
}

// TmpfsMountSpec specifies one size-bounded tmpfs mount inside the sandbox.
type TmpfsMountSpec struct {
	Target   string `json:"target"`
	MaxBytes int64  `json:"max_bytes"`
}

// DefaultTmpfsMaxBytes is 512 MiB per FUN-114 §1.
const DefaultTmpfsMaxBytes int64 = 512 * 1024 * 1024

// BuildLinuxNamespaceSpec constructs the canonical Linux namespace + pivot_root +
// tmpfs + loopback-only CLONE_NEWNET specification for a sandbox.
func BuildLinuxNamespaceSpec(workspacePath string, netPolicy spi.NetworkPolicy, tmpfsMaxBytes int64, proxySocket string) LinuxNamespaceSpec {
	if netPolicy == "" {
		netPolicy = spi.NetworkPolicyNone
	}
	if tmpfsMaxBytes <= 0 {
		tmpfsMaxBytes = DefaultTmpfsMaxBytes
	}
	flags := CloneNewUser | CloneNewPID | CloneNewNS | CloneNewIPC | CloneNewUTS
	loopbackOnly := false
	if netPolicy != spi.NetworkPolicyHost {
		flags |= CloneNewNet
		loopbackOnly = true
	}
	return LinuxNamespaceSpec{
		Enabled:               true,
		CloneFlags:            flags,
		EnableLoopbackOnly:    loopbackOnly,
		NetworkPolicy:         netPolicy,
		AllowLocalProxyBridge: netPolicy == spi.NetworkPolicyAllowlistProxy && proxySocket != "",
		ProxySocketPath:       proxySocket,
		PivotRootReadOnly:     true,
		WorkspaceBindPath:     workspacePath,
		TmpfsMounts: []TmpfsMountSpec{
			{Target: "/tmp", MaxBytes: tmpfsMaxBytes},
			{Target: "/home/agent", MaxBytes: tmpfsMaxBytes},
		},
		HiddenHostPaths: slices.Clone(DefaultHiddenHostPaths),
		NoNewPrivs:      true,
		SeccompTSYNC:    true,
	}
}

// BPFFilter is a portable classic BPF instruction matching Linux struct sock_filter.
type BPFFilter struct {
	Code uint16 `json:"code"`
	JT   uint8  `json:"jt"`
	JF   uint8  `json:"jf"`
	K    uint32 `json:"k"`
}

// SeccompData mirrors Linux struct seccomp_data for deterministic BPF evaluation.
type SeccompData struct {
	NR                 uint32
	Arch               uint32
	InstructionPointer uint64
	Args               [6]uint64
}

// SeccompPolicy specifies the FUN-114 seccomp-BPF hardening policy:
//   - PR_SET_NO_NEW_PRIVS + SECCOMP_FILTER_FLAG_TSYNC
//   - Allows AF_UNIX and loopback AF_INET/AF_INET6 (SOCK_STREAM/SOCK_DGRAM)
//     so `go test` and `httptest.NewServer` work cleanly inside CLONE_NEWNET
//   - Blocks AF_PACKET, any SOCK_RAW, and all high-risk kernel syscalls with EPERM.
type SeccompPolicy struct {
	Enabled               bool     `json:"enabled"`
	NoNewPrivs            bool     `json:"no_new_privs"`
	Flags                 uint32   `json:"flags"`
	DefaultAction         uint32   `json:"default_action"`
	DenyErrno             uint32   `json:"deny_errno"`
	AllowedSocketDomains  []string `json:"allowed_socket_domains"`
	AllowedSocketTypes    []string `json:"allowed_socket_types"`
	BlockedSocketDomains  []string `json:"blocked_socket_domains"`
	BlockedSocketTypes    []string `json:"blocked_socket_types"`
	BlockedSyscalls       []string `json:"blocked_syscalls"`
}

// DefaultSeccompPolicy returns the canonical FUN-114 seccomp-BPF specification.
func DefaultSeccompPolicy() SeccompPolicy {
	return SeccompPolicy{
		Enabled:              true,
		NoNewPrivs:           true,
		Flags:                SeccompFilterFlagTSYNC,
		DefaultAction:        SeccompRetAllow,
		DenyErrno:            uint32(syscall.EPERM),
		AllowedSocketDomains: []string{"AF_UNIX", "AF_INET", "AF_INET6"},
		AllowedSocketTypes:   []string{"SOCK_STREAM", "SOCK_DGRAM"},
		BlockedSocketDomains: []string{"AF_PACKET"},
		BlockedSocketTypes:   []string{"SOCK_RAW"},
		BlockedSyscalls: []string{
			"io_uring_setup",
			"io_uring_enter",
			"io_uring_register",
			"ptrace",
			"mount",
			"umount2",
			"keyctl",
			"add_key",
			"request_key",
			"userfaultfd",
			"bpf",
			"kexec_load",
			"kexec_file_load",
			"process_vm_readv",
			"process_vm_writev",
			"unshare",
			"setns",
		},
	}
}

type archSyscallTable struct {
	auditArch uint32
	socketNR  uint32
	byName    map[string]uint32
}

var syscallTables = map[string]archSyscallTable{
	"amd64": {
		auditArch: AuditArchX86_64,
		socketNR:  41,
		byName: map[string]uint32{
			"ptrace":            101,
			"mount":             165,
			"umount2":           166,
			"kexec_load":        246,
			"add_key":           248,
			"request_key":       249,
			"keyctl":            250,
			"unshare":           272,
			"setns":             308,
			"process_vm_readv":  310,
			"process_vm_writev": 311,
			"kexec_file_load":   320,
			"bpf":               321,
			"userfaultfd":       323,
			"io_uring_setup":    425,
			"io_uring_enter":    426,
			"io_uring_register": 427,
		},
	},
	"arm64": {
		auditArch: AuditArchAArch64,
		socketNR:  198,
		byName: map[string]uint32{
			"umount2":           39,
			"mount":             40,
			"unshare":           97,
			"kexec_load":        104,
			"ptrace":            117,
			"add_key":           217,
			"request_key":       218,
			"keyctl":            219,
			"setns":             268,
			"process_vm_readv":  270,
			"process_vm_writev": 271,
			"bpf":               280,
			"userfaultfd":       282,
			"kexec_file_load":   294,
			"io_uring_setup":    425,
			"io_uring_enter":    426,
			"io_uring_register": 427,
		},
	},
}

// SyscallNumber returns the Linux syscall number for name on goarch ("amd64" or "arm64").
func SyscallNumber(goarch, name string) (uint32, bool) {
	tbl, ok := syscallTables[goarch]
	if !ok {
		return 0, false
	}
	if name == "socket" {
		return tbl.socketNR, true
	}
	nr, ok := tbl.byName[name]
	return nr, ok
}

// AuditArchForGOARCH returns the Linux AUDIT_ARCH_* constant for goarch.
func AuditArchForGOARCH(goarch string) (uint32, error) {
	tbl, ok := syscallTables[goarch]
	if !ok {
		return 0, fmt.Errorf("isolated: unsupported seccomp arch %q", goarch)
	}
	return tbl.auditArch, nil
}

// CompileBPF compiles policy into an executable Linux classic seccomp-BPF filter
// program for goarch ("amd64" or "arm64").
func (p SeccompPolicy) CompileBPF(goarch string) ([]BPFFilter, error) {
	tbl, ok := syscallTables[goarch]
	if !ok {
		return nil, fmt.Errorf("isolated: unsupported seccomp arch %q", goarch)
	}
	denyRet := SeccompRetErrno | (p.DenyErrno & 0xffff)
	if p.DenyErrno == 0 {
		denyRet = SeccompRetErrno | uint32(syscall.EPERM)
	}
	allowRet := p.DefaultAction
	if allowRet == 0 {
		allowRet = SeccompRetAllow
	}

	blockedNRs := make([]uint32, 0, len(p.BlockedSyscalls))
	for _, name := range p.BlockedSyscalls {
		nr, exists := tbl.byName[name]
		if !exists {
			return nil, fmt.Errorf("isolated: unknown blocked syscall %q for %s", name, goarch)
		}
		blockedNRs = append(blockedNRs, nr)
	}

	// Build with symbolic labels so jump offsets are exact and verifiable.
	type rawInst struct {
		code  uint16
		jtLbl string
		jfLbl string
		jt    uint8
		jf    uint8
		k     uint32
		label string
	}
	var prog []rawInst
	emit := func(inst rawInst) { prog = append(prog, inst) }

	// 1. Validate architecture.
	emit(rawInst{code: bpfLD | bpfW | bpfABS, k: offArch})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: tbl.auditArch, jt: 1, jf: 0})
	emit(rawInst{code: bpfRET | bpfK, k: SeccompRetKillProcess})

	// 2. Load syscall number.
	emit(rawInst{code: bpfLD | bpfW | bpfABS, k: offNR})

	// 3. Block dangerous syscalls -> ret_deny.
	for _, nr := range blockedNRs {
		emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: nr, jtLbl: "ret_deny", jf: 0})
	}

	// 4. Filter socket(domain, type, protocol); allow all other syscalls.
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: tbl.socketNR, jt: 0, jfLbl: "ret_allow"})

	// 4a. Block AF_PACKET immediately.
	emit(rawInst{code: bpfLD | bpfW | bpfABS, k: offArg0})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: afPacket, jtLbl: "ret_deny", jf: 0})

	// 4b. Block SOCK_RAW across ALL socket families (mask off SOCK_NONBLOCK / SOCK_CLOEXEC).
	emit(rawInst{code: bpfLD | bpfW | bpfABS, k: offArg1})
	emit(rawInst{code: bpfALU | bpfAND | bpfK, k: sockMask})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: sockRaw, jtLbl: "ret_deny", jf: 0})

	// 4c. Allow AF_UNIX (any non-raw type) and AF_INET/AF_INET6 only with SOCK_STREAM or SOCK_DGRAM.
	emit(rawInst{code: bpfLD | bpfW | bpfABS, k: offArg0})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: afUnix, jtLbl: "ret_allow", jf: 0})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: afInet, jtLbl: "check_inet_type", jf: 0})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: afInet6, jtLbl: "check_inet_type", jfLbl: "ret_deny"})

	// check_inet_type:
	emit(rawInst{label: "check_inet_type", code: bpfLD | bpfW | bpfABS, k: offArg1})
	emit(rawInst{code: bpfALU | bpfAND | bpfK, k: sockMask})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: sockStrm, jtLbl: "ret_allow", jf: 0})
	emit(rawInst{code: bpfJMP | bpfJEQ | bpfK, k: sockDgram, jtLbl: "ret_allow", jfLbl: "ret_deny"})

	// Terminal return nodes.
	emit(rawInst{label: "ret_deny", code: bpfRET | bpfK, k: denyRet})
	emit(rawInst{label: "ret_allow", code: bpfRET | bpfK, k: allowRet})

	labels := make(map[string]int)
	for i, ins := range prog {
		if ins.label != "" {
			labels[ins.label] = i
		}
	}

	out := make([]BPFFilter, len(prog))
	for i, ins := range prog {
		jt := ins.jt
		jf := ins.jf
		if ins.jtLbl != "" {
			target := labels[ins.jtLbl]
			delta := target - (i + 1)
			if delta < 0 || delta > 255 {
				return nil, fmt.Errorf("isolated: bpf jump out of range (%d)", delta)
			}
			jt = uint8(delta)
		}
		if ins.jfLbl != "" {
			target := labels[ins.jfLbl]
			delta := target - (i + 1)
			if delta < 0 || delta > 255 {
				return nil, fmt.Errorf("isolated: bpf jump out of range (%d)", delta)
			}
			jf = uint8(delta)
		}
		out[i] = BPFFilter{Code: ins.code, JT: jt, JF: jf, K: ins.k}
	}
	return out, nil
}

// EvalBPF executes a compiled classic seccomp-BPF program against synthetic
// seccomp_data and returns the resulting SECCOMP_RET_* action word.
func EvalBPF(prog []BPFFilter, data SeccompData) (uint32, error) {
	if len(prog) == 0 {
		return 0, fmt.Errorf("isolated: empty BPF program")
	}
	// Serialize SeccompData into 64-byte little-endian buffer matching Linux struct seccomp_data.
	var pkt [64]byte
	binary.LittleEndian.PutUint32(pkt[0:4], data.NR)
	binary.LittleEndian.PutUint32(pkt[4:8], data.Arch)
	binary.LittleEndian.PutUint64(pkt[8:16], data.InstructionPointer)
	for i := 0; i < 6; i++ {
		binary.LittleEndian.PutUint64(pkt[16+i*8:24+i*8], data.Args[i])
	}

	var acc uint32
	for pc := 0; pc < len(prog); {
		ins := prog[pc]
		switch ins.Code {
		case bpfLD | bpfW | bpfABS:
			if int(ins.K)+4 > len(pkt) {
				return 0, fmt.Errorf("isolated: bpf load offset %d out of bounds", ins.K)
			}
			acc = binary.LittleEndian.Uint32(pkt[ins.K : ins.K+4])
			pc++
		case bpfALU | bpfAND | bpfK:
			acc &= ins.K
			pc++
		case bpfJMP | bpfJEQ | bpfK:
			if acc == ins.K {
				pc += 1 + int(ins.JT)
			} else {
				pc += 1 + int(ins.JF)
			}
		case bpfRET | bpfK:
			return ins.K, nil
		default:
			return 0, fmt.Errorf("isolated: unsupported BPF opcode 0x%x at pc=%d", ins.Code, pc)
		}
	}
	return 0, fmt.Errorf("isolated: BPF program exited without RET")
}
