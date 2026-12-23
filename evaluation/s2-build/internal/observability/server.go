package observability

import (
	"fmt"
	"log"
	"net/http"
	_ "net/http/pprof"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
)

var counters sync.Map

func Add(name string, delta int64) {
	value, _ := counters.LoadOrStore(name, &atomic.Int64{})
	value.(*atomic.Int64).Add(delta)
}

func Set(name string, value int64) {
	counter, _ := counters.LoadOrStore(name, &atomic.Int64{})
	counter.(*atomic.Int64).Store(value)
}

func Handler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("/debug/pprof/", http.DefaultServeMux)
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		var mem runtime.MemStats
		runtime.ReadMemStats(&mem)
		_, _ = fmt.Fprintf(w, "secure_transfer_go_goroutines %d\nsecure_transfer_go_heap_bytes %d\n", runtime.NumGoroutine(), mem.HeapAlloc)
		var names []string
		counters.Range(func(key, _ any) bool { names = append(names, key.(string)); return true })
		sort.Strings(names)
		for _, name := range names {
			value, _ := counters.Load(name)
			_, _ = fmt.Fprintf(w, "secure_transfer_%s %d\n", name, value.(*atomic.Int64).Load())
		}
	})
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	return mux
}

func Start(address string) {
	if address == "" {
		return
	}
	go func() {
		log.Printf("diagnostics listening on %s", address)
		if err := http.ListenAndServe(address, Handler()); err != nil {
			log.Printf("diagnostics stopped: %v", err)
		}
	}()
}
