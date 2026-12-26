"""Usage (from backend/):  python -m app.cli seed | verify-audit [--org ORG_ID]"""
import argparse
import sys

from .audit import verify_chain
from .db import SessionLocal, init_db
from .models import Organization


def main():
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("seed")
    va = sub.add_parser("verify-audit")
    va.add_argument("--org", default=None)
    args = parser.parse_args()

    if args.cmd == "seed":
        from .seed import seed
        seed()
        return 0
    if args.cmd == "verify-audit":
        init_db()
        db = SessionLocal()
        try:
            orgs = ([db.query(Organization).filter_by(id=args.org).first()] if args.org
                    else db.query(Organization).all())
            ok = True
            for org in orgs:
                if not org:
                    print(f"Organization {args.org} not found.")
                    return 2
                result = verify_chain(db, org.id)
                print(f"{org.name} ({org.id}): valid={result['valid']} "
                      f"entries={result['entries']} first_bad_id={result['first_bad_id']}")
                ok = ok and result["valid"]
            return 0 if ok else 1
        finally:
            db.close()


if __name__ == "__main__":
    sys.exit(main())
