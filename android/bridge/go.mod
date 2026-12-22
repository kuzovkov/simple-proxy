module simpleproxy/bridge

go 1.27.1

replace github.com/xjasonlyu/tun2socks/v2 => ../third_party/tun2socks

require github.com/xjasonlyu/tun2socks/v2 v2.0.0-00010101000000-000000000000

require (
	github.com/google/btree v1.1.3 // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.uber.org/atomic v1.12.0 // indirect
	go.uber.org/multierr v1.11.0 // indirect
	go.uber.org/zap v1.28.0 // indirect
	golang.org/x/exp v0.0.0-20261011100332-faecfb24eb49 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/time v0.16.0 // indirect
	gvisor.dev/gvisor v0.0.0-20261010064756-cd110d9dec04 // indirect
)
