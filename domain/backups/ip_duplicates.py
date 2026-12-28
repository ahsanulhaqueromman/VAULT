"""Query-independent configured-assignment evidence. No raw text is retained."""
from domain.backups import ip_search, secret_masking

MAX_SOURCE_ASSIGNMENTS=25_000


def assignments(text):
    if len(text)>ip_search.MAX_CANDIDATE_CHARS:
        raise ValueError("Assignment source exceeds parser budget")
    visible=secret_masking.mask(text)
    lines=visible.split("\n")
    original=text.split("\n")
    if len(lines)!=len(original):
        raise ValueError("Assignment masking changed line positions")
    result={};unknown=0
    for record in ip_search._records(lines):
        if record["kind"]!="assigned":continue
        meta=record["meta"];n=record["line"]
        row={"kind":"assigned","address":str(record["address_obj"]),
             "network":str(record["network_obj"]) if record["network_obj"] else None,
             "interface":meta.name if meta else None,"vrf":meta.vrf if meta else None,
             "disabled":record["disabled"] or (meta.disabled if meta else False)}
        if ip_search.duplicate_address(row) is None:continue
        key=ip_search.duplicate_key(row)
        if key is None:
            unknown+=1;continue
        row.pop("kind");row.pop("disabled")
        row.update(line=n,digest=ip_search.line_digest(lines[n-1]),
                   admin_digest=ip_search.line_digest(original[n-1]))
        # Same assigned host/VRF/interface is one observed assignment.
        result.setdefault((*key,row["interface"]),row)
        if len(result)>MAX_SOURCE_ASSIGNMENTS:
            raise ValueError("Assignment source exceeds evidence budget")
    return list(result.values()),unknown
