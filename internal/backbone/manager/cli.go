package manager

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"aravpn/core/schema"
	"aravpn/internal/backbone"
)

const Help = `ara node backbone pair  /  ara-backbone
  keygen   --name NAME --side edge|exit
  plan     --config PAIR.json (use --config - for standard input / чтение из stdin)
  plan     --name NAME --edge IP --exit IP --edge-key PUBLIC --exit-key PUBLIC
           --subnet RFC1918/28 --slot N --wg-port PORT
           [--edge-status FILE | --tcp PORTS --udp PORTS]
           [--link ID --mode auto|direct|emergency] [--paths ipip,gre] [--mtu N]
           [--rescue-ssh] --out PAIR.json
  test     --config PAIR.json --side edge|exit --hash SHA256
  apply    --config PAIR.json --side edge|exit --hash SHA256
           [--edge-status FILE] [--panel-user USER]
  status   --name NAME --side edge|exit
  router   use --side router for local traffic on a Linux router / роль входа для локальных программ роутера
  set      --name NAME --hash SHA256 --mode auto|direct|emergency [--primary ipip|gre] [--retry-direct]
  rollback --name NAME --side edge|exit --hash SHA256

Auto uses fresh Edge probes. Bring up both sides before an outage.
Автоматический режим следит за пробами Edge. Подготовьте обе стороны до отказа.
Use only public WireGuard keys here. Never paste a private key.
Указывайте только открытые ключи WireGuard. Закрытые ключи остаются на узлах.`

type options struct {
	name, side, config, hash, mode, primary, statusFile, user, instance string
	retry                                                               bool
}

func portList(raw string) ([]int, error) {
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	var out []int
	for _, part := range parts {
		n, e := strconv.ParseUint(strings.TrimSpace(part), 10, 16)
		if e != nil {
			return nil, errors.New("invalid comma-separated ports / укажите порты через запятую")
		}
		out = append(out, int(n))
	}
	return out, nil
}
func readPair(path string) (backbone.Pair, error) {
	if path == "-" {
		b, err := io.ReadAll(io.LimitReader(os.Stdin, backbone.MaxDocument+1))
		if err != nil {
			return backbone.Pair{}, err
		}
		return backbone.Decode(b)
	}
	f, err := os.Open(path)
	if err != nil {
		return backbone.Pair{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > backbone.MaxDocument {
		return backbone.Pair{}, errors.New("expected a regular pair file / нужен обычный файл параметров пары")
	}
	b, err := io.ReadAll(io.LimitReader(f, backbone.MaxDocument+1))
	if err != nil {
		return backbone.Pair{}, err
	}
	return backbone.Decode(b)
}
func bad(err error) (any, string, error) { return nil, schema.CodeValidation, err }
func Run(ctx context.Context, args []string) (any, string, error) {
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		return Help, "", nil
	}
	var o options
	var p backbone.Pair
	var paths, tcp, udp, out string
	action := args[0]
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	switch action {
	case "run", "cleanup":
		fs.StringVar(&o.instance, "instance", "", "")
	case "keygen", "rollback", "status", "set":
		fs.StringVar(&o.name, "name", "", "")
		if action != "set" {
			fs.StringVar(&o.side, "side", "", "")
		} else {
			o.side = backbone.Edge
		}
		if action == "set" || action == "rollback" {
			fs.StringVar(&o.hash, "hash", "", "")
		}
		if action == "set" {
			fs.StringVar(&o.mode, "mode", "", "")
			fs.StringVar(&o.primary, "primary", "", "")
			fs.BoolVar(&o.retry, "retry-direct", false, "")
		}
	case "test", "apply":
		fs.StringVar(&o.config, "config", "", "")
		fs.StringVar(&o.side, "side", "", "")
		fs.StringVar(&o.hash, "hash", "", "")
		if action == "apply" {
			fs.StringVar(&o.statusFile, "edge-status", "", "")
			fs.StringVar(&o.user, "panel-user", "", "")
		}
	case "plan":
		p.Version = 1
		fs.StringVar(&o.config, "config", "", "")
		fs.StringVar(&p.Name, "name", "", "")
		fs.StringVar(&p.LinkID, "link", "", "")
		fs.StringVar(&p.Mode, "mode", backbone.Auto, "")
		fs.TextVar(&p.Edge.IPv4, "edge", netip.Addr{}, "")
		fs.TextVar(&p.Exit.IPv4, "exit", netip.Addr{}, "")
		fs.StringVar(&p.Edge.PublicKey, "edge-key", "", "")
		fs.StringVar(&p.Exit.PublicKey, "exit-key", "", "")
		fs.TextVar(&p.Subnet, "subnet", netip.Prefix{}, "")
		fs.IntVar(&p.Slot, "slot", 1, "")
		fs.IntVar(&p.Port, "wg-port", 51820, "")
		fs.IntVar(&p.MTU, "mtu", 0, "")
		fs.BoolVar(&p.RescueSSH, "rescue-ssh", false, "")
		fs.StringVar(&o.statusFile, "edge-status", "", "")
		fs.StringVar(&paths, "paths", "ipip,gre", "")
		fs.StringVar(&tcp, "tcp", "", "")
		fs.StringVar(&udp, "udp", "", "")
		fs.StringVar(&out, "out", "", "")
	default:
		return bad(errors.New(Help))
	}
	if err := fs.Parse(args[1:]); err != nil || fs.NArg() != 0 {
		return bad(errors.New(Help))
	}
	if action == "plan" || action == "apply" || action == "test" {
		var err error
		if o.config != "" {
			if action == "plan" && fs.NFlag() != 1 {
				return bad(errors.New("use either --config or creation flags / не смешивайте файл и параметры"))
			}
			p, err = readPair(o.config)
			if err != nil {
				return bad(err)
			}
		} else if action == "plan" {
			p.Paths = strings.Split(paths, ",")
			if p.TCP, err = portList(tcp); err != nil {
				return bad(err)
			}
			if p.UDP, err = portList(udp); err != nil {
				return bad(err)
			}
			if o.statusFile != "" {
				if tcp != "" || udp != "" || p.LinkID == "" {
					return bad(errors.New("use --edge-status with --link instead of --tcp and --udp / для автозаполнения укажите связь без списка портов"))
				}
				f, err := os.Open(o.statusFile)
				if err != nil {
					return bad(err)
				}
				defer f.Close()
				if fi, e := f.Stat(); e != nil || !fi.Mode().IsRegular() || fi.Size() > 4<<20 {
					return bad(errors.New("invalid Edge status file / проверьте файл состояния Edge"))
				}
				report := backbone.ReadDirectReport(f, p.LinkID, time.Now())
				if len(report.TCP)+len(report.UDP) == 0 {
					return bad(errors.New("no fresh Edge service ports, use --tcp and --udp / укажите порты вручную через --tcp и --udp"))
				}
				p.TCP, p.UDP = report.TCP, report.UDP
			}
		} else {
			return bad(errors.New("--config required / укажите файл пары"))
		}
		plan, err := p.Plan()
		if err != nil {
			return bad(err)
		}
		if action == "plan" {
			if out != "" {
				b, _ := json.MarshalIndent(plan.Config, "", "  ")
				f, err := os.OpenFile(out, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
				if err != nil {
					return bad(err)
				}
				_, err = f.Write(append(b, '\n'))
				err = errors.Join(err, f.Close())
				if err != nil {
					return bad(err)
				}
			}
			return plan, "", nil
		}
		if plan.Hash != o.hash {
			return nil, schema.CodePlanStale, errors.New("plan changed, check its hash / сверьте хеш плана")
		}
		o.name = p.Name
		p = plan.Config
	}
	if o.side == "router" {
		o.side = backbone.Edge
	}
	if action != "run" && action != "cleanup" {
		id, err := backbone.Instance(o.name, o.side)
		if err != nil {
			return bad(err)
		}
		o.instance = id
	}
	if (action == "set" || action == "rollback") && len(o.hash) != 64 {
		return bad(errors.New("plan hash required / укажите хеш плана"))
	}
	return operate(ctx, action, o, p)
}

func Print(result any, ru bool) {
	switch v := result.(type) {
	case string:
		fmt.Println(v)
	case map[string]string:
		if key, ok := v["public_key"]; ok {
			fmt.Println(key)
			return
		}
		b, _ := json.MarshalIndent(v, "", "  ")
		fmt.Println(string(b))
	case backbone.Status:
		yes := func(ok bool) string {
			if ru {
				if ok {
					return "да"
				}
				return "нет"
			}
			if ok {
				return "yes"
			}
			return "no"
		}
		label := func(state string) string {
			if state == "ipip" || state == "gre" {
				return strings.ToUpper(state)
			}
			if ru {
				phrases := map[string]string{
					"healthy": "доступен", "checking": "проверка", "down": "нет связи", "unknown": "нет данных",
					"suspect": "нет ответа", "recovering": "проверка возврата", "stale": "данные устарели",
					"ports_changed": "проверьте порты", "unavailable": "нет доступных путей",
					"auto": "автоматический", "emergency": "только резерв", "direct": "обычные каналы",
				}
				if v := phrases[state]; v != "" {
					return v
				}
			}
			return state
		}
		if v.Trial {
			if ru {
				fmt.Println("Проверка пройдена. Маршруты приложений не изменены.")
			} else {
				fmt.Println("Trial passed. Application routes are unchanged.")
			}
		} else if ru {
			fmt.Printf("%s · режим %s · маршрут %s · вторая сторона подтвердила %s\n", v.Name, label(v.Mode), label(v.Route), yes(v.PeerConfirmed))
		} else {
			fmt.Printf("%s · mode %s · route %s · peer confirmed %s\n", v.Name, v.Mode, v.Route, yes(v.PeerConfirmed))
		}
		if v.TransportHealth != "" {
			if ru {
				fmt.Printf("Канал ARA · %s\n", label(v.TransportHealth))
			} else {
				fmt.Printf("ARA transports · %s\n", v.TransportHealth)
			}
		}
		for _, s := range v.Paths {
			rtt := "—"
			if s.RTT != nil {
				rtt = fmt.Sprintf("%.2f ms", *s.RTT)
				if ru {
					rtt = fmt.Sprintf("%.2f мс", *s.RTT)
				}
			}
			if ru {
				fmt.Printf("%-4s · %s · %s · MTU %d · внешний интерфейс %s · WireGuard %s · обмен ключами %s", label(s.Kind), label(s.State), rtt, s.MTU, yes(s.OuterUp), yes(s.WGUp), yes(s.Handshake))
				if s.RecoverySeconds > 0 {
					fmt.Printf(" · до возврата %d с", s.RecoverySeconds)
				}
			} else {
				fmt.Printf("%-4s · %s · %s · MTU %d · outer up %s · WireGuard up %s · handshake %s", label(s.Kind), s.State, rtt, s.MTU, yes(s.OuterUp), yes(s.WGUp), yes(s.Handshake))
				if s.RecoverySeconds > 0 {
					fmt.Printf(" · return in %d s", s.RecoverySeconds)
				}
			}
			fmt.Println()
		}
		if v.DirectRTT != nil {
			if ru {
				fmt.Printf("Проба обычного пути · %.2f мс · до возврата %d с\n", *v.DirectRTT, v.ReturnSeconds)
			} else {
				fmt.Printf("Standard path probe · %.2f ms · retry in %d s\n", *v.DirectRTT, v.ReturnSeconds)
			}
		}
		for _, lane := range v.Paths {
			if addr := v.SSHPeers[lane.Kind]; addr != "" {
				fmt.Printf("SSH · %s · %s\n", lane.Kind, addr)
			}
		}
		fmt.Printf("SHA256 %s\n", v.Hash)
	default:
		b, _ := json.MarshalIndent(result, "", "  ")
		fmt.Println(string(b))
	}
}

func Main(ctx context.Context, args []string) int {
	var clean []string
	machine, ru := false, strings.HasPrefix(os.Getenv("LANG"), "ru")
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "--json":
			machine = true
		case "--lang":
			if i+1 < len(args) {
				i++
				ru = args[i] == "ru"
			} else {
				return schema.ExitUsage
			}
		default:
			clean = append(clean, args[i])
		}
	}
	result, code, err := Run(ctx, clean)
	if err != nil {
		if machine {
			_ = json.NewEncoder(os.Stdout).Encode(schema.NewErrorEnvelope(code, "error."+code, false, map[string]any{"detail": err.Error()}))
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		return schema.ExitCodeFor(code)
	}
	if machine {
		_ = json.NewEncoder(os.Stdout).Encode(schema.NewEnvelope(result))
	} else if result != nil {
		Print(result, ru)
	}
	return 0
}

func current(name, side string) (backbone.Status, error) {
	s, err := ReadStatus(Runtime, name, side)
	if err != nil {
		return s, err
	}
	if !s.Fresh(time.Now()) {
		return s, errors.New("stale tunnel observation / данные туннеля устарели")
	}
	return s, nil
}
