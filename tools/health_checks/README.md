# Health checks

Run all adapter health checks with:

    python3 lib/recon_check.py            # full probe report (text)
    python3 lib/recon_check.py --json     # machine-readable

or through the framework CLI:

    python3 integrations/xeiran/bbx.py tools check

Health = binary present + version probe succeeds + known-limit status.
A binary existing is never reported as "working" on its own.
