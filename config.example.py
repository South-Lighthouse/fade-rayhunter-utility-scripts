# config.example.py — copy this to config.py and fill in your API keys.
#
# Provider order = query priority. Leave api_key as "YOUR_…" to skip a provider.
# BeaconDB needs no key; keep api_key as None to enable it.

PROVIDERS = [
    {
        "name":    "OpenCellID",
        "api_key": "YOUR_OPENCELLID_API_KEY",   # free at opencellid.org
    },
    {
        "name":    "Google",
        "api_key": "YOUR_GOOGLE_API_KEY",        # requires a billing-enabled GCP project
    },
    {
        "name":    "BeaconDB",
        "api_key": None,                         # community database, no key needed
    },
]
