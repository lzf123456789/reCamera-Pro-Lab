//go:build !linux && !windows

package netif

func detectGateways() map[string]string {
	return map[string]string{}
}
