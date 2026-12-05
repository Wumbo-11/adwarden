package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/irbis-sh/zen-desktop/internal/asset"
	"github.com/irbis-sh/zen-desktop/internal/certgen"
	"github.com/irbis-sh/zen-desktop/internal/certstore"
	"github.com/irbis-sh/zen-desktop/internal/constants"
	"github.com/irbis-sh/zen-desktop/internal/filter"
	"github.com/irbis-sh/zen-desktop/internal/filter/whitelistserver"
	"github.com/irbis-sh/zen-desktop/internal/filterliststore"
	"github.com/irbis-sh/zen-desktop/internal/networkrules"
	"github.com/irbis-sh/zen-desktop/internal/networkrules/rule"
	"github.com/irbis-sh/zen-desktop/internal/process"
	"github.com/irbis-sh/zen-desktop/internal/proxy"
)

type pemCertStore struct {
	ca certstore.CA
}

func (s *pemCertStore) GetCA() (certstore.CA, error) {
	return s.ca, nil
}

type logObserver struct {
	verbose bool
}

func (o logObserver) OnFilterBlock(method, url, referer string, rules []rule.Rule, _ process.Info) {
	if o.verbose {
		log.Printf("BLOCK %s %s", method, url)
	}
}

func (o logObserver) OnFilterRedirect(method, url, to, referer string, rules []rule.Rule, _ process.Info) {
	if o.verbose {
		log.Printf("REDIRECT %s %s -> %s", method, url, to)
	}
}

func (o logObserver) OnFilterModify(method, url, referer string, rules []rule.Rule, _ process.Info) {}

func (o logObserver) OnFilterBlockCNAME(method, url, cname, referer string, rules []rule.Rule, _ process.Info) {
	if o.verbose {
		log.Printf("BLOCK-CNAME %s %s (%s)", method, url, cname)
	}
}

func loadCA(certPath, keyPath string) (certstore.CA, error) {
	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		return certstore.CA{}, fmt.Errorf("read ca cert: %w", err)
	}
	certBlock, _ := pem.Decode(certBytes)
	if certBlock == nil {
		return certstore.CA{}, errors.New("invalid ca cert PEM")
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return certstore.CA{}, fmt.Errorf("parse ca cert: %w", err)
	}

	keyBytes, err := os.ReadFile(keyPath)
	if err != nil {
		return certstore.CA{}, fmt.Errorf("read ca key: %w", err)
	}
	keyBlock, _ := pem.Decode(keyBytes)
	if keyBlock == nil {
		return certstore.CA{}, errors.New("invalid ca key PEM")
	}

	var signer crypto.Signer
	if k, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes); err == nil {
		if s, ok := k.(crypto.Signer); ok {
			signer = s
		}
	}
	if signer == nil {
		if k, err := x509.ParseECPrivateKey(keyBlock.Bytes); err == nil {
			signer = k
		}
	}
	if signer == nil {
		if k, err := x509.ParsePKCS1PrivateKey(keyBlock.Bytes); err == nil {
			signer = k
		}
	}
	if signer == nil {
		return certstore.CA{}, errors.New("unsupported ca private key format")
	}

	return certstore.CA{
		Cert:           cert,
		Key:            signer,
		HardwareBacked: false,
	}, nil
}

func makeResolver(dnsAddr string) *net.Resolver {
	if !strings.Contains(dnsAddr, ":") {
		dnsAddr += ":53"
	}
	dialer := &net.Dialer{Timeout: 5 * time.Second}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, dnsAddr)
		},
	}
}

func main() {
	port := flag.Int("port", 8899, "listen port on 127.0.0.1")
	caCert := flag.String("ca-cert", "", "path to CA cert PEM")
	caKey := flag.String("ca-key", "", "path to CA key PEM")
	filtersDir := flag.String("filters-dir", "", "directory containing .txt filter lists")
	filtersList := flag.String("filters-list", "", "optional file listing enabled filter .txt paths (one per line)")
	customRules := flag.String("custom-rules", "", "optional path to custom rules file")
	cacheDir := flag.String("cache-dir", "", "cache dir for filter list store")
	dnsAddr := flag.String("dns", "1.1.1.1:53", "upstream DNS server ip:port")
	memLimitMB := flag.Int("mem-limit-mb", 96, "soft Go memory limit in MiB")
	verbose := flag.Bool("verbose", false, "log blocked requests")
	flag.Parse()

	if *memLimitMB > 0 {
		debug.SetMemoryLimit(int64(*memLimitMB) << 20)
		debug.SetGCPercent(50)
	}

	resolver := makeResolver(*dnsAddr)
	net.DefaultResolver = resolver

	ca, err := loadCA(*caCert, *caKey)
	if err != nil {
		log.Fatalf("loadCA: %v", err)
	}
	certGen, err := certgen.NewCertGenerator(&pemCertStore{ca: ca}, "Combus")
	if err != nil {
		log.Fatalf("NewCertGenerator: %v", err)
	}

	if *cacheDir == "" {
		*cacheDir = filepath.Join(os.TempDir(), "combus-zen-cache")
	}
	_ = os.MkdirAll(*cacheDir, 0o700)
	flStore, err := filterliststore.New(*cacheDir)
	if err != nil {
		log.Fatalf("filterliststore.New: %v", err)
	}

	netRules := networkrules.New()
	wlSrv := whitelistserver.New(netRules)
	assetEng, err := asset.NewEngine(constants.LocalEndpointHost)
	if err != nil {
		log.Fatalf("asset.NewEngine: %v", err)
	}
	flt, err := filter.NewFilter(netRules, assetEng, flStore, logObserver{verbose: *verbose}, wlSrv)
	if err != nil {
		log.Fatalf("filter.NewFilter: %v", err)
	}

	loaded := 0
	var paths []string
	if *filtersList != "" {
		if raw, err := os.ReadFile(*filtersList); err == nil {
			for _, line := range strings.Split(string(raw), "\n") {
				p := strings.TrimSpace(line)
				if p != "" {
					paths = append(paths, p)
				}
			}
		}
	} else if *filtersDir != "" {
		entries, err := os.ReadDir(*filtersDir)
		if err != nil {
			log.Printf("warn: read filters-dir %s: %v", *filtersDir, err)
		} else {
			sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
			for _, e := range entries {
				if !e.IsDir() && strings.HasSuffix(strings.ToLower(e.Name()), ".txt") {
					paths = append(paths, filepath.Join(*filtersDir, e.Name()))
				}
			}
		}
	}
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			log.Printf("warn: open %s: %v", p, err)
			continue
		}
		if err := flt.AddReader(f, filepath.Base(p), true); err != nil {
			log.Printf("warn: parse %s: %v", filepath.Base(p), err)
		} else {
			loaded++
		}
		_ = f.Close()
	}
	if *customRules != "" {
		if f, err := os.Open(*customRules); err == nil {
			_ = flt.AddReader(f, "custom", true)
			_ = f.Close()
		}
	}

	flt.Finalize()
	runtime.GC()
	debug.FreeOSMemory()

	p, err := proxy.NewProxy(
		flt,
		certGen,
		*port,
		nil,
		constants.LocalEndpointHost,
		asset.NewHandler(assetEng),
		resolver,
		nil,
	)
	if err != nil {
		log.Fatalf("proxy.NewProxy: %v", err)
	}

	actualPort, err := p.Start()
	if err != nil {
		log.Fatalf("proxy.Start: %v", err)
	}
	log.Printf("COMBUS_ZEN_READY port=%d lists=%d", actualPort, loaded)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	<-sigCh
	_ = p.Stop()
}
