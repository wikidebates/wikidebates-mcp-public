"""Read-only local profile/dependency check before any private review deployment.

Does not open a publication ledger, start a service, reveal a credential or
make a network request. A successful result is not proof of proxy/TLS,
interactive authentication, provider account access or production readiness.
"""
import argparse
import importlib.metadata
import json
from pathlib import Path
import re
import sys

from social_cli import configuration
from social_publication import _secure_directory
from social_review import review_configuration

# Exact versions used by the synthetic signed-token tests. A different
# reviewed dependency lock requires running those tests under that lock.
REFERENCE = {"PyJWT": "2.15.0", "cryptography": "51.0.1", "cffi": "2.1.1",
             "pycparser": "3.0", "gunicorn": "27.0.1"}


def version(package):
    try:
        version = importlib.metadata.version(package)
        return version if re.fullmatch(r"[A-Za-z0-9._+!-]{1,60}", version) else None
    except Exception:
        return None


def inspect(directory):
    directory = Path(directory).absolute()
    report = {"version": 1, "read_only": True, "dependencies": {
        x: version(x) for x in REFERENCE},
        "private_directory": False, "publication_profile": False,
        "publication_paused": False, "budget_zero": False, "review_profile": False,
        "dedicated_oidc_profile": False, "status": "blocked",
        "reference_dependency_versions": False,
        "live_identity_verified": False, "proxy_tls_verified": False}
    report["reference_dependency_versions"] = all(report["dependencies"][k] == v for k, v in REFERENCE.items())
    try:
        _secure_directory(directory)
        report["private_directory"] = True
        cfg, _ = configuration(directory)
        report["publication_profile"] = True
        report["publication_paused"] = not cfg["enabled"]
        report["budget_zero"] = cfg["monthly_cap_microusd"] == 0
        review = review_configuration(directory)
        report["review_profile"] = True
        from social_review_oidc import auth_configuration
        auth_configuration(directory, review)
        report["dedicated_oidc_profile"] = True
        if (all(report["dependencies"].values()) and report["reference_dependency_versions"]
                and report["publication_paused"]
                and report["budget_zero"]):
            report["status"] = "local_profiles_ready_for_paused_test"
    except Exception:
        pass
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    args = parser.parse_args()
    result = inspect(args.directory)
    print(json.dumps(result, sort_keys=True))
    return 0 if result["status"] == "local_profiles_ready_for_paused_test" else 1


if __name__ == "__main__":
    sys.exit(main())
