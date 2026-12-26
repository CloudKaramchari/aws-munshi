"""Month-wise billing report per member account (and per service), with an Excel export.

Data comes from the ``costs_monthly`` collection that cost ingestion fills from Cost Explorer
(MONTHLY granularity, grouped by LINKED_ACCOUNT and SERVICE). Read through a connection to the
management (payer) account, LINKED_ACCOUNT covers every member account of the Organization.
"""
from __future__ import annotations

import datetime as dt
import io
import re
from collections import defaultdict
from typing import Dict, List, Optional

from .. import db as dbmod
from ..exposure import csv_safe

MONTH_RE = re.compile(r"^\d{4}-(0[1-9]|1[0-2])$")
MAX_MONTHS = 24


def parse_months(raw: Optional[str]) -> List[str]:
    """'2026-05,2026-06' -> sorted unique months. Raises ValueError on bad input."""
    months = sorted({m.strip() for m in (raw or "").split(",") if m.strip()})
    bad = [m for m in months if not MONTH_RE.match(m)]
    if bad:
        raise ValueError(f"Months must look like YYYY-MM: {', '.join(bad[:5])}")
    if len(months) > MAX_MONTHS:
        raise ValueError(f"Pick at most {MAX_MONTHS} months")
    return months


def month_label(month: str) -> str:
    return dt.date(int(month[:4]), int(month[5:7]), 1).strftime("%b %Y")


def account_names(db) -> Dict[str, Dict[str, Optional[str]]]:
    """Account id -> name/OU/email: scanned accounts first, then names Cost Explorer reported."""
    meta = db[dbmod.META].find_one({"_id": "finops"}) or {}
    out = {aid: {"name": name, "ou": None, "email": None} for aid, name in (meta.get("billing_account_names") or {}).items()}
    for a in db[dbmod.ACCOUNTS].find({}, {"name": 1, "ou": 1, "email": 1}):
        out[a["_id"]] = {"name": a.get("name") or out.get(a["_id"], {}).get("name"), "ou": a.get("ou"), "email": a.get("email")}
    return out


SOURCES = {"organization": "Organization view (management account)", "member": "Member accounts' own billing"}


def _coll(db, source: str):
    return db[dbmod.COSTS_MONTHLY_OWN if source == "member" else dbmod.COSTS_MONTHLY]


def _account_month_totals(db, source: str, months: List[str], account_ids: Optional[List[str]]) -> Dict[str, Dict[str, float]]:
    match: dict = {"month": {"$in": months}}
    if account_ids:
        match["account_id"] = {"$in": account_ids}
    out: Dict[str, Dict[str, float]] = defaultdict(lambda: defaultdict(float))
    for r in _coll(db, source).aggregate([{"$match": match},
                                          {"$group": {"_id": {"a": "$account_id", "m": "$month"}, "t": {"$sum": "$amount"}}}]):
        out[r["_id"]["a"]][r["_id"]["m"]] += r["t"]
    return out


def available_months(db, source: str = "organization") -> List[dict]:
    current = dt.date.today().strftime("%Y-%m")
    rows = _coll(db, source).aggregate([
        {"$group": {"_id": "$month", "total": {"$sum": "$amount"}, "estimated": {"$max": "$estimated"},
                    "accounts": {"$addToSet": "$account_id"}}},
    ])
    out = [{"month": r["_id"], "label": month_label(r["_id"]), "total": round(r["total"], 2),
            "accounts": len(r["accounts"]), "partial": r["_id"] == current or bool(r.get("estimated"))} for r in rows]
    return sorted(out, key=lambda r: r["month"], reverse=True)


def monthly_report(db, months: List[str], account_ids: Optional[List[str]] = None, source: str = "organization") -> dict:
    """Accounts x months, each with a service breakdown, from one billing source, compared with the other one."""
    match: dict = {"month": {"$in": months}}
    if account_ids:
        match["account_id"] = {"$in": account_ids}
    cells: Dict[str, Dict[str, Dict[str, float]]] = defaultdict(lambda: defaultdict(lambda: defaultdict(float)))
    estimated = set()
    own_ce: Dict[str, set] = defaultdict(set)  # account -> months read from the member account's own Cost Explorer
    for r in _coll(db, source).find(match, {"month": 1, "account_id": 1, "service": 1, "amount": 1, "estimated": 1, "source": 1}):
        cells[r["account_id"]][r["service"]][r["month"]] += r["amount"]
        if r.get("estimated"):
            estimated.add(r["month"])
        if source == "organization" and r.get("source") == "member_account":
            own_ce[r["account_id"]].add(r["month"])

    names = account_names(db)
    other_source = "member" if source == "organization" else "organization"
    other = _account_month_totals(db, other_source, months, account_ids)
    accounts, month_totals, service_totals = [], defaultdict(float), defaultdict(lambda: defaultdict(float))
    for account_id, services in cells.items():
        acct_months: Dict[str, float] = defaultdict(float)
        svc_rows = []
        for service, by_month in services.items():
            for m, v in by_month.items():
                acct_months[m] += v
                month_totals[m] += v
                service_totals[service][m] += v
            total = sum(by_month.values())
            if not any(round(v, 2) for v in by_month.values()):
                continue  # services that billed nothing in these months (free tier, fully credited)
            svc_rows.append({"service": service, "months": {m: round(by_month.get(m, 0.0), 2) for m in months},
                             "total": round(total, 2)})
        info = names.get(account_id, {})
        accounts.append({
            "account_id": account_id, "name": info.get("name") or account_id, "ou": info.get("ou"), "email": info.get("email"),
            "months": {m: round(acct_months.get(m, 0.0), 2) for m in months},
            "total": round(sum(acct_months.values()), 2),
            "services": sorted(svc_rows, key=lambda s: -s["total"]),
            "pre_org_months": sorted(own_ce.get(account_id, ())),
            "compare": ({"months": {m: round(other[account_id].get(m, 0.0), 2) for m in months},
                         "total": round(sum(other[account_id].values()), 2),
                         "difference": round(sum(acct_months.values()) - sum(other[account_id].values()), 2)}
                        if account_id in other else None),
        })
    accounts.sort(key=lambda a: -a["total"])
    services = sorted(
        ({"service": s, "months": {m: round(v.get(m, 0.0), 2) for m in months}, "total": round(sum(v.values()), 2)}
         for s, v in service_totals.items()),
        key=lambda s: -s["total"],
    )
    current = dt.date.today().strftime("%Y-%m")
    meta = db[dbmod.META].find_one({"_id": "finops"}) or {}
    own_status = meta.get("own_billing") or {}
    # Accounts billed in the other source but missing here (e.g. own billing could not be read).
    missing = sorted(set(other) - set(cells))
    unavailable = [{"account_id": a, "name": (names.get(a) or {}).get("name") or a,
                    "other_total": round(sum(other[a].values()), 2),
                    "error": (own_status.get(a) or {}).get("error") if source == "member" else None}
                   for a in missing if round(sum(other[a].values()), 2)]
    return {
        "source": source,
        "source_label": SOURCES[source],
        "compare_source": other_source,
        "compare_label": SOURCES[other_source],
        "compare_total": round(sum(sum(v.values()) for v in other.values()), 2),
        "unavailable": unavailable,
        "months": [{"month": m, "label": month_label(m), "partial": m == current or m in estimated} for m in months],
        "accounts": accounts,
        "services": [s for s in services if s["total"] or any(s["months"].values())],
        "totals": {m: round(month_totals.get(m, 0.0), 2) for m in months},
        "grand_total": round(sum(month_totals.values()), 2),
        "metric": meta.get("cost_metric") or "UnblendedCost",
        "currency": "USD",
    }


# ------------------------------------------------------------------- Excel
def to_xlsx(report: dict, organization: Optional[str] = None) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter

    money_fmt = '"$"#,##0.00'
    head_font = Font(bold=True, color="FFFFFF")
    head_fill = PatternFill("solid", fgColor="1F3A5F")
    total_font = Font(bold=True)
    total_fill = PatternFill("solid", fgColor="E8EEF5")
    top_border = Border(top=Side(style="thin", color="1F3A5F"))
    months = report["months"]
    month_heads = [m["label"] + (" (partial)" if m["partial"] else "") for m in months]

    def txt(v):
        return csv_safe(v) if isinstance(v, str) else v

    def sheet(ws, headers: List[str], rows: List[list], money_from: int, widths: List[int], title: str):
        ws.append([title])
        ws["A1"].font = Font(bold=True, size=13)
        info = (f"{report.get('source_label', 'Organization view')} · {report['metric']} · {report['currency']} · "
                f"generated {dt.datetime.now(dt.timezone.utc):%Y-%m-%d %H:%M} UTC")
        ws.append([f"{organization} · {info}" if organization else info])
        ws["A2"].font = Font(italic=True, color="666666")
        ws.append([])
        ws.append(headers)
        header_row = ws.max_row
        for c in ws[header_row]:
            c.font, c.fill, c.alignment = head_font, head_fill, Alignment(horizontal="center", vertical="center", wrap_text=True)
        for row in rows:
            ws.append([txt(v) for v in row])
        last = ws.max_row
        # Total row as formulas, so edits in Excel stay consistent.
        total_row = ["Total"] + [""] * (money_from - 1)
        for col in range(money_from + 1, len(headers) + 1):
            letter = get_column_letter(col)
            total_row.append(f"=SUM({letter}{header_row + 1}:{letter}{last})" if last > header_row else 0)
        ws.append(total_row)
        for c in ws[ws.max_row]:
            c.font, c.fill, c.border = total_font, total_fill, top_border
        for row in ws.iter_rows(min_row=header_row + 1, max_row=ws.max_row, min_col=money_from + 1, max_col=len(headers)):
            for c in row:
                c.number_format = money_fmt
        for i, w in enumerate(widths, start=1):
            ws.column_dimensions[get_column_letter(i)].width = w
        ws.freeze_panes = ws.cell(row=header_row + 1, column=money_from + 1)
        if last > header_row:
            ws.auto_filter.ref = f"A{header_row}:{get_column_letter(len(headers))}{last}"

    wb = Workbook()
    ws = wb.active
    ws.title = "By account"
    other_head = "Organization view total" if report.get("source") == "member" else "Own billing total"
    sheet(ws, ["Account ID", "Account name", "OU", *month_heads, "Total", other_head, "Difference"],
          [[a["account_id"], a["name"], a.get("ou") or "", *[a["months"][m["month"]] for m in months], a["total"],
            (a.get("compare") or {}).get("total"), (a.get("compare") or {}).get("difference")]
           for a in report["accounts"]],
          3, [16, 30, 18, *[14] * len(months), 16, 18, 14], f"Billing by account · {report.get('source_label', '')}".rstrip(" ·"))
    if report.get("unavailable"):
        ws.append([])
        ws.append(["Not in this source (billed only in the other one):"])
        ws.cell(row=ws.max_row, column=1).font = Font(italic=True, color="666666")
        for u in report["unavailable"]:
            ws.append([u["account_id"], u["name"], csv_safe(u.get("error") or "")])
    notes = [a for a in report["accounts"] if a.get("pre_org_months")]
    if notes:
        ws.append([])
        ws.append(["Months read from the member account's own Cost Explorer (before it joined the Organization):"])
        ws.cell(row=ws.max_row, column=1).font = Font(italic=True, color="666666")
        for a in notes:
            ws.append([a["account_id"], a["name"], ", ".join(month_label(m) for m in a["pre_org_months"])])

    sheet(wb.create_sheet("By account & service"), ["Account ID", "Account name", "Service", *month_heads, "Total"],
          [[a["account_id"], a["name"], s["service"], *[s["months"][m["month"]] for m in months], s["total"]]
           for a in report["accounts"] for s in a["services"]],
          3, [16, 30, 44, *[14] * len(months), 16], "Billing by account and service")

    sheet(wb.create_sheet("By service"), ["Service", *month_heads, "Total"],
          [[s["service"], *[s["months"][m["month"]] for m in months], s["total"]] for s in report["services"]],
          1, [44, *[14] * len(months), 16], "Billing by service")

    buf = io.BytesIO()
    wb.save(buf)
    return buf.getvalue()
