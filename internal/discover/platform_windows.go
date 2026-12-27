package discover

func platformMethods(o Options, m *Methods, s *Setup) {
	s.Mode = ModeNative
	workers := max(o.Concurrency/4, 64) // each call blocks for up to ~1-3s
	m.ARP = &NativeARP{Workers: workers, Rate: o.Sweep.Rate}
	m.ICMP = &NativeICMP{Workers: workers, Rate: o.Sweep.Rate, Retries: o.Sweep.Retries, Timeout: o.Sweep.Grace}
}
