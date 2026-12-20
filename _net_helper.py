def _net(url, timeout=60, ua=None, cap=10 * 1024 * 1024):
    """DNS-proof remote fetch: urllib's timeout is PER-RECV and does
    NOT cover getaddrinfo — a blackholed resolver hangs urlopen
    forever (seen repeatedly on the macos CI runner; the faulthandler
    dump pinned it to module-eval frame with no python line). The
    exchange runs in a worker thread; the caller-side future timeout
    caps DNS + connect + TLS + read as one wall-clock budget, and
    shutdown(wait=False) detaches a stuck worker instead of hanging
    on it (the v1.13.9 deadlock)."""
    import concurrent.futures as _cf
    req = urllib.request.Request(url, headers=(ua or UA) if ua is not None else UA)
    _ex = _cf.ThreadPoolExecutor(max_workers=1)

    def _fetch():
        return urllib.request.urlopen(req, timeout=timeout).read(cap)

    try:
        fut = _ex.submit(_fetch)
        return fut.result(timeout=timeout + 5)
    finally:
        _ex.shutdown(wait=False, cancel_futures=True)