#!/usr/bin/env python3
import argparse
import csv
import gzip
import hashlib
import io
import json
import os
import re
import unicodedata
import urllib.parse
import urllib.request
from collections import Counter, OrderedDict
from datetime import date, datetime, timezone

DILA_API = "https://api-lannuaire.service-public.gouv.fr/api/explore/v2.1/catalog/datasets/api-lannuaire-administration/records"
DILA_EXPORT = "https://api-lannuaire.service-public.gouv.fr/api/explore/v2.1/catalog/datasets/api-lannuaire-administration/exports/json"
FINESS_DATASET_API = "https://www.data.gouv.fr/api/1/datasets/finess-structures-1/"
FINESS_CATEGORY_CODE_SYSTEM_URL = "https://smt.esante.gouv.fr/fhir/CodeSystem/tre-r397-categorie-entite-geographique-exercice"
FINESS_CATEGORY_CODE_SYSTEM_CANONICAL = "https://smt.esante.gouv.fr/fhir/CodeSystem/tre-r397-categorie-entite-geographique-exercice"
FINESS_COMMUNE_TABS_URL = "https://mos.esante.gouv.fr/NOS/TRE_R13-CommuneOM/TRE_R13-CommuneOM.tabs"
TODAY = date.today().isoformat()


def normalize_fr_number(value):
    if value is None:
        return None
    text = str(value).strip().replace("(0)", "")
    if not text:
        return None
    if text.startswith("+"):
        normalized = "+" + re.sub(r"\D", "", text[1:])
        return normalized if re.fullmatch(r"\+33[1-9]\d{8}", normalized) else None
    digits = re.sub(r"\D", "", text)
    if re.fullmatch(r"0[1-9]\d{8}", digits):
        return "+33" + digits[1:]
    if re.fullmatch(r"33[1-9]\d{8}", digits):
        return "+" + digits
    if re.fullmatch(r"0033[1-9]\d{8}", digits):
        return "+33" + digits[4:]
    return None


def department_from_postal_code(postal_code):
    if not postal_code:
        return ""
    text = str(postal_code).strip()
    if text.startswith(("97", "98")) and len(text) >= 3:
        return text[:3]
    return text[:2] if len(text) >= 2 else ""


def read_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def write_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        json.dump(data, handle, ensure_ascii=False, indent=2)
        handle.write("\n")


def write_compact_json(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(path, "wb") as handle:
        handle.write(payload)
    return payload


def write_gzip(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with gzip.open(path, "wb") as handle:
        handle.write(payload)


def sha256_bytes(payload):
    return hashlib.sha256(payload).hexdigest()


def canonical_json_sha256(payload):
    parsed = json.loads(payload.decode("utf-8-sig"))
    canonical = json.dumps(
        parsed,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def write_bytes(path, payload):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(payload)


def parse_embedded_json(value):
    if not value:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
            return parsed if isinstance(parsed, list) else []
        except json.JSONDecodeError:
            return []
    return []


def url_bytes(url, accept="application/octet-stream"):
    request = urllib.request.Request(
        url,
        headers={
            "Accept": accept,
            "User-Agent": "BloqueurAppelsOfficialNumbersBuilder/1.0",
        },
    )
    with urllib.request.urlopen(request, timeout=60) as response:
        return response.read()


def url_json(url, accept="application/json"):
    return json.loads(url_bytes(url, accept).decode("utf-8-sig"))


def download_file(url, target_path):
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "BloqueurAppelsOfficialNumbersBuilder/1.0"},
    )
    with urllib.request.urlopen(request, timeout=180) as response:
        with open(target_path, "wb") as handle:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                handle.write(chunk)


def stable_id(normalized_number):
    digest = hashlib.sha256(normalized_number.encode("ascii")).hexdigest()[:16]
    return "official_numbers_fr_" + digest


def clean_text(value):
    if value is None:
        return ""
    return re.sub(r"\s+", " ", str(value)).strip()


def normalized_label(value):
    text = unicodedata.normalize("NFKD", clean_text(value).lower())
    text = "".join(char for char in text if not unicodedata.combining(char))
    return re.sub(r"\s+", " ", re.sub(r"[^a-z0-9]+", " ", text)).strip()


def title_city(value):
    value = clean_text(value)
    return value.title() if value else ""


def iter_fhir_concepts(concepts):
    for concept in concepts or []:
        yield concept
        yield from iter_fhir_concepts(concept.get("concept"))


def fhir_concept_status(concept):
    for item in concept.get("property") or []:
        if item.get("code") == "status":
            return clean_text(item.get("valueCode")) or "active"
    return "active"


def valid_business_label(value):
    label = clean_text(value)
    if not label or label.isdigit() or len(label) > 300:
        return False
    lowered = label.lower()
    if lowered.startswith(("http://", "https://", "{", "[")):
        return False
    if re.search(r"</?[a-z][^>]*>", label, flags=re.IGNORECASE):
        return False
    return True


def load_finess_category_nomenclature(payload=None):
    payload = payload or url_json(FINESS_CATEGORY_CODE_SYSTEM_URL, "application/fhir+json")
    if payload.get("resourceType") != "CodeSystem":
        raise RuntimeError("Nomenclature FINESS invalide: resourceType")
    if payload.get("url") != FINESS_CATEGORY_CODE_SYSTEM_CANONICAL:
        raise RuntimeError("Nomenclature FINESS invalide: URL canonique")
    labels = {}
    statuses = {}
    invalid = []
    for concept in iter_fhir_concepts(payload.get("concept")):
        code = clean_text(concept.get("code"))
        label = clean_text(concept.get("display"))
        if not code:
            continue
        if not valid_business_label(label):
            invalid.append(code)
            continue
        labels[code] = label
        statuses[code] = fhir_concept_status(concept)
    if not labels:
        raise RuntimeError("Nomenclature FINESS vide")
    return labels, statuses, {
        "source": FINESS_CATEGORY_CODE_SYSTEM_URL,
        "canonical": payload.get("url"),
        "version": clean_text(payload.get("version")),
        "date": clean_text(payload.get("date")),
        "conceptCount": len(labels),
        "invalidConceptCodes": sorted(invalid),
    }


def load_finess_commune_nomenclature(text=None):
    text = text or url_bytes(FINESS_COMMUNE_TABS_URL, "text/plain").decode("utf-8-sig")
    rows = list(csv.reader(io.StringIO(text), delimiter=";"))
    if len(rows) < 4 or len(rows[1]) < 8:
        raise RuntimeError("Nomenclature des communes FINESS invalide")
    labels = {}
    active = set()
    for row in rows[3:]:
        if len(row) < 8:
            continue
        code = clean_text(row[1])
        label = clean_text(row[4])
        date_end = clean_text(row[6])
        if not code or not valid_business_label(label):
            continue
        if code not in labels or not date_end:
            labels[code] = label
        if not date_end:
            active.add(code)
    if not labels:
        raise RuntimeError("Nomenclature des communes FINESS vide")
    return labels, {
        "source": FINESS_COMMUNE_TABS_URL,
        "version": clean_text(rows[1][7]),
        "date": clean_text(rows[1][7]),
        "conceptCount": len(labels),
        "activeConceptCount": len(active),
    }


def finess_city(address, commune_labels, city_stats):
    city = title_city(address.get("ligneAcheminement"))
    if city:
        city_stats["fromLigneAcheminement"] += 1
        return city
    commune_code = clean_text(address.get("cogCommune"))
    if commune_code and commune_code in commune_labels:
        city_stats["fromCogCommune"] += 1
        return clean_text(commune_labels[commune_code])
    city_stats["unresolved"] += 1
    if commune_code:
        city_stats["unresolvedCodes"][commune_code] += 1
    return ""


def source_rank(source):
    authority = source.get("authority", "")
    entity_type = source.get("entityType", "")
    if authority == "FHF" and source.get("validated") is True:
        return 0
    if authority == "FINESS" and entity_type == "EGE":
        return 1
    if authority == "FINESS" and entity_type == "PMEJ":
        return 2
    if authority == "DILA":
        return 3
    if authority == "FHF":
        return 4
    return 9


def candidate_selection_key(source, candidate):
    return (
        source_rank(source),
        clean_text(source.get("sourceId")),
        clean_text(source.get("authority")),
        clean_text(source.get("entityType")),
        candidate["displayName"],
        candidate["city"],
        candidate["postalCode"],
        candidate["department"],
        candidate["category"],
    )


DILA_RESOLUTION_UNIQUE = "UNIQUE"
DILA_RESOLUTION_EQUIVALENT = "EQUIVALENT"
DILA_RESOLUTION_PARENT_SELECTED = "PARENT_SELECTED"
DILA_RESOLUTION_AMBIGUOUS = "AMBIGUOUS_SHARED_NUMBER"

DILA_PARENT_NAME_PATTERNS = (
    r"^ademe\b",
    r"^agence nationale\b",
    r"^agence regionale\b",
    r"^autorite\b",
    r"^centre hospitalier\b",
    r"^direction generale\b",
    r"^hopital\b",
    r"^mairie\b",
    r"^ministere\b",
    r"^prefecture\b",
    r"^universite\b",
)

DILA_CHILD_NAME_PATTERNS = (
    r"^antenne\b",
    r"^bureau\b",
    r"^cellule\b",
    r"^commission\b",
    r"^commissions\b",
    r"^departement\b",
    r"^direction\b",
    r"^mission\b",
    r"^secretariat\b",
    r"^service\b",
    r"^sous direction\b",
)

DILA_AMBIGUOUS_SHARED_CATEGORIES = {
    "cicas",
    "point_justice",
    "sip",
}

DILA_COMMUNAL_PARENT_CATEGORIES = {"mairie"}
DILA_COMMUNAL_CHILD_CATEGORIES = {"ccas"}


def dila_functional_key(candidate):
    return (
        candidate.get("displayName", ""),
        candidate.get("city", ""),
        candidate.get("postalCode", ""),
        candidate.get("department", ""),
        candidate.get("category", ""),
    )


def dila_technical_key(candidate):
    source = candidate.get("sources", [{}])[0]
    return (
        clean_text(source.get("sourceId")),
        candidate.get("displayName", ""),
        candidate.get("city", ""),
        candidate.get("postalCode", ""),
        candidate.get("department", ""),
        candidate.get("category", ""),
    )


def dila_name_matches_any(name, patterns):
    return any(re.search(pattern, name) for pattern in patterns)


def dila_acronyms(value):
    return {
        normalized_label(match)
        for match in re.findall(r"\(([A-Z0-9]{2,})\)", clean_text(value))
    }


def dila_parent_base_score(name):
    if re.search(r"^mairie\b", name):
        return 150
    if re.search(r"^autorite\b", name):
        return 145
    if re.search(r"^ademe\b", name):
        return 145
    if re.search(r"^centre hospitalier\b", name) or re.search(r"^hopital\b", name):
        return 140
    if re.search(r"^direction generale\b", name):
        return 135
    if re.search(r"^agence nationale\b", name) or re.search(r"^agence regionale\b", name):
        return 130
    if re.search(r"^universite\b", name) or re.search(r"^prefecture\b", name):
        return 125
    if re.search(r"^ministere\b", name):
        return 110
    return 100


def dila_parent_candidate_score(candidate, candidates):
    name = normalized_label(candidate.get("displayName"))
    category = normalized_label(candidate.get("category"))
    city = normalized_label(candidate.get("city"))
    if not dila_name_matches_any(name, DILA_PARENT_NAME_PATTERNS):
        return -1
    base_score = dila_parent_base_score(name)

    other_candidates = [item for item in candidates if item is not candidate]
    if not other_candidates:
        return -1

    if category in DILA_COMMUNAL_PARENT_CATEGORIES:
        has_communal_child = any(
            normalized_label(item.get("city")) == city
            and normalized_label(item.get("category")) in DILA_COMMUNAL_CHILD_CATEGORIES
            for item in other_candidates
        )
        return base_score if has_communal_child else -1

    child_count = sum(
        1
        for item in other_candidates
        if dila_name_matches_any(normalized_label(item.get("displayName")), DILA_CHILD_NAME_PATTERNS)
    )
    same_city_count = sum(
        1
        for item in other_candidates
        if city and normalized_label(item.get("city")) == city
    )
    same_category_count = sum(
        1
        for item in other_candidates
        if category and normalized_label(item.get("category")) == category
    )
    acronym_matches = 0
    acronyms = dila_acronyms(candidate.get("displayName"))
    if acronyms:
        for item in other_candidates:
            item_name = normalized_label(item.get("displayName"))
            if any(acronym and acronym in item_name for acronym in acronyms):
                acronym_matches += 1

    other_count = len(other_candidates)
    same_city_ratio = same_city_count / other_count if other_count else 0
    same_category_ratio = same_category_count / other_count if other_count else 0

    if acronym_matches:
        return base_score + 90 + acronym_matches
    if child_count and same_city_ratio >= 0.8 and same_category_ratio >= 0.8:
        return base_score + 80 + child_count
    if child_count >= 3 and same_category_ratio >= 0.8:
        return base_score + 70 + child_count
    return -1


def resolve_dila_candidates(candidates):
    if len(candidates) == 1:
        return candidates[0], DILA_RESOLUTION_UNIQUE, False

    functional_keys = {dila_functional_key(candidate) for candidate in candidates}
    if len(functional_keys) == 1:
        return sorted(candidates, key=dila_technical_key)[0], DILA_RESOLUTION_EQUIVALENT, True

    scored_parents = [
        (dila_parent_candidate_score(candidate, candidates), candidate)
        for candidate in candidates
    ]
    scored_parents = [
        (score, candidate)
        for score, candidate in scored_parents
        if score >= 0
    ]
    if scored_parents:
        scored_parents.sort(key=lambda item: (-item[0], dila_technical_key(item[1])))
        return scored_parents[0][1], DILA_RESOLUTION_PARENT_SELECTED, False

    categories = {
        normalized_label(candidate.get("category"))
        for candidate in candidates
        if candidate.get("category")
    }
    cities = {
        normalized_label(candidate.get("city"))
        for candidate in candidates
        if candidate.get("city")
    }
    if len(categories) == 1 and (len(cities) > 1 or next(iter(categories), "") in DILA_AMBIGUOUS_SHARED_CATEGORIES):
        return sorted(candidates, key=dila_technical_key)[0], DILA_RESOLUTION_AMBIGUOUS, False

    return sorted(candidates, key=dila_technical_key)[0], DILA_RESOLUTION_AMBIGUOUS, False


def resolve_dila_shared_numbers(groups):
    stats = Counter(
        {
            "multiCandidateNumbers": 0,
            "equivalentResolved": 0,
            "parentResolved": 0,
            "ambiguousSharedNumbers": 0,
            "sourceIdFinalTieBreakUsed": 0,
        }
    )
    for normalized, current in list(groups.items()):
        candidates = current.get("_dilaCandidates", [])
        if not candidates:
            continue
        selected, status, technical_tie = resolve_dila_candidates(candidates)
        if len(candidates) > 1:
            stats["multiCandidateNumbers"] += 1
        if status == DILA_RESOLUTION_EQUIVALENT:
            stats["equivalentResolved"] += 1
        elif status == DILA_RESOLUTION_PARENT_SELECTED:
            stats["parentResolved"] += 1
        elif status == DILA_RESOLUTION_AMBIGUOUS:
            stats["ambiguousSharedNumbers"] += 1
        if technical_tie:
            stats["sourceIdFinalTieBreakUsed"] += 1

        merged_sources = current["sources"]
        selected = dict(selected)
        selected["sources"] = merged_sources
        selected["_dilaCandidates"] = candidates
        selected["_selectedAuthority"] = "DILA"
        selected["_selectionKey"] = candidate_selection_key(merged_sources[0], selected)
        selected["dilaResolutionStatus"] = status
        groups[normalized] = selected
    return dict(stats)


def record_invalid_french_phone(rejected, raw):
    rejected.append(
        {
            "reason": "invalid_french_phone_format",
            "source": clean_text(raw.get("authority")),
            "sourceId": clean_text(raw.get("sourceId")),
            "rawValue": clean_text(raw.get("phone")),
        }
    )


def add_candidate(groups, rejected, raw):
    normalized = normalize_fr_number(raw.get("phone"))
    if normalized is None:
        record_invalid_french_phone(rejected, raw)
        return
    if not clean_text(raw.get("displayName")):
        rejected.append({"reason": "missing_name", "source": raw.get("authority", ""), "value": normalized})
        return
    if raw.get("status") != "ACTIVE":
        rejected.append({"reason": "inactive", "source": raw.get("authority", ""), "value": normalized})
        return
    postal_code = clean_text(raw.get("postalCode"))
    source = OrderedDict(
        authority=raw.get("authority", ""),
        sourceId=clean_text(raw.get("sourceId")),
        entityType=clean_text(raw.get("entityType")),
        url=clean_text(raw.get("url")),
        lastSeenDate=raw.get("lastSeenDate", TODAY),
    )
    if raw.get("authority") == "DILA":
        source["dilaTypeOrganisme"] = clean_text(raw.get("dilaTypeOrganisme"))
        source["dilaCategory"] = clean_text(raw.get("dilaCategory"))
        source["dilaPivotTypeServiceLocal"] = clean_text(raw.get("dilaPivotTypeServiceLocal"))
    if raw.get("validated") is True:
        source["validated"] = True
    if raw.get("finessJuridique"):
        source["finessJuridique"] = clean_text(raw.get("finessJuridique"))
    if raw.get("categoryCode"):
        source["categoryCode"] = clean_text(raw.get("categoryCode"))
        source["categoryCodeSystem"] = clean_text(raw.get("categoryCodeSystem"))
    candidate = {
        "normalizedNumber": normalized,
        "displayName": clean_text(raw.get("displayName")),
        "city": title_city(raw.get("city")),
        "postalCode": postal_code,
        "department": clean_text(raw.get("department")) or department_from_postal_code(postal_code),
        "category": clean_text(raw.get("category")),
        "categoryCode": clean_text(raw.get("categoryCode")),
        "categoryCodeSystem": clean_text(raw.get("categoryCodeSystem")),
        "status": "ACTIVE",
        "sources": [source],
    }
    candidate["_selectionKey"] = candidate_selection_key(source, candidate)
    candidate["_selectedAuthority"] = source.get("authority", "")
    if source.get("authority") == "DILA":
        candidate["_dilaCandidates"] = [candidate]
    if normalized not in groups:
        groups[normalized] = candidate
        return
    current = groups[normalized]
    existing = {(s.get("authority"), s.get("sourceId"), s.get("entityType")) for s in current["sources"]}
    key = (source.get("authority"), source.get("sourceId"), source.get("entityType"))
    if key not in existing:
        current["sources"].append(source)
    if source.get("authority") == "DILA":
        current.setdefault("_dilaCandidates", [])
        if key not in existing:
            current["_dilaCandidates"].append(candidate)
    current_key = current["_selectionKey"]
    new_key = candidate["_selectionKey"]
    higher_priority = new_key[0] < current_key[0]
    deterministic_dila_tie = (
        new_key[0] == current_key[0]
        and candidate["_selectedAuthority"] == "DILA"
        and current["_selectedAuthority"] == "DILA"
        and new_key < current_key
    )
    if higher_priority or deterministic_dila_tie:
        merged_sources = current["sources"]
        merged_dila_candidates = current.get("_dilaCandidates")
        groups[normalized] = candidate
        groups[normalized]["sources"] = merged_sources
        if deterministic_dila_tie and merged_dila_candidates is not None:
            groups[normalized]["_dilaCandidates"] = merged_dila_candidates


def new_stats():
    return {
        "examined": 0,
        "withPhone": 0,
        "validNumbers": 0,
        "rejectedNumbers": 0,
        "active": 0,
    }


def fetch_dila(groups, rejected, limit, frozen_records=None):
    stats = new_stats()
    if frozen_records is not None:
        if isinstance(frozen_records, dict):
            frozen_records = frozen_records.get("results", [])
        records = frozen_records[:limit] if limit else frozen_records
    elif limit:
        query = urllib.parse.urlencode({"limit": limit, "where": "telephone is not null"})
        payload = url_json(DILA_API + "?" + query)
        records = payload.get("results", [])
    else:
        query = urllib.parse.urlencode({"where": "telephone is not null", "timezone": "Europe/Paris"})
        records = url_json(DILA_EXPORT + "?" + query)
    for record in records:
        stats["examined"] += 1
        phones = parse_embedded_json(record.get("telephone"))
        if phones:
            stats["withPhone"] += 1
        addresses = parse_embedded_json(record.get("adresse"))
        pivots = parse_embedded_json(record.get("pivot"))
        address = addresses[0] if addresses else {}
        category = ""
        if pivots and isinstance(pivots[0], dict):
            category = clean_text(pivots[0].get("type_service_local"))
        category = category or clean_text(record.get("type_organisme")) or clean_text(record.get("categorie"))
        pivot_type_service_local = ""
        if pivots and isinstance(pivots[0], dict):
            pivot_type_service_local = clean_text(pivots[0].get("type_service_local"))
        for phone in phones[:1]:
            value = phone.get("valeur") if isinstance(phone, dict) else phone
            before = len(rejected)
            add_candidate(groups, rejected, {
                "authority": "DILA",
                "sourceId": record.get("id"),
                "entityType": "ADMINISTRATION",
                "url": record.get("url_service_public"),
                "phone": value,
                "displayName": record.get("nom"),
                "city": address.get("nom_commune"),
                "postalCode": address.get("code_postal"),
                "department": department_from_postal_code(address.get("code_postal")),
                "category": category,
                "dilaTypeOrganisme": record.get("type_organisme"),
                "dilaCategory": record.get("categorie"),
                "dilaPivotTypeServiceLocal": pivot_type_service_local,
                "status": "ACTIVE" if str(record.get("statut_de_diffusion")).lower() in ("true", "1") else "INACTIVE",
                "lastSeenDate": TODAY,
            })
            if len(rejected) == before:
                stats["validNumbers"] += 1
            else:
                stats["rejectedNumbers"] += 1
    return stats


def latest_finess_resource(metadata=None):
    metadata = metadata or url_json(FINESS_DATASET_API)
    resources = metadata.get("resources", [])
    daily = [r for r in resources if r.get("format") == "json.gz" and "journalier" in r.get("title", "")]
    selected = daily[0] if daily else next((r for r in resources if r.get("format") == "json.gz"), None)
    if not selected:
        raise RuntimeError("FINESS json.gz introuvable")
    return selected


def latest_finess_url(metadata=None):
    selected = latest_finess_resource(metadata)
    return selected.get("url") or selected.get("latest")


def fetch_finess(groups, rejected, limit, cache_dir, required_numbers, category_labels, category_statuses, commune_labels, frozen_archive=None):
    url = latest_finess_url() if frozen_archive is None else ""
    os.makedirs(cache_dir, exist_ok=True)
    if frozen_archive is not None:
        archive = frozen_archive
    else:
        file_name = os.path.basename(urllib.parse.urlparse(url).path) or "finess-structures.json.gz"
        archive = os.path.join(cache_dir, file_name)
        if not os.path.exists(archive):
            download_file(url, archive)
    with gzip.open(archive, "rt", encoding="utf-8") as handle:
        payload = json.load(handle)
    added = 0
    stats = new_stats()
    category_codes = Counter()
    unresolved_category_codes = Counter()
    city_stats = {
        "fromLigneAcheminement": 0,
        "fromCogCommune": 0,
        "unresolved": 0,
        "unresolvedCodes": Counter(),
    }
    found_required = set()
    for pmej in payload.get("pmej", []):
        stats["examined"] += 1
        pmej_info = pmej.get("informationsGeneralesPMEJ", {})
        if pmej.get("etatObjet") == "A":
            stats["active"] += 1
            for contact in pmej.get("contact") or []:
                phone = ((contact or {}).get("telecom") or {}).get("telephone")
                normalized = normalize_fr_number(phone)
                if phone:
                    stats["withPhone"] += 1
                if normalized:
                    should_add = (not limit) or added < limit or normalized in required_numbers
                    if not should_add:
                        continue
                    address = (pmej.get("adresse") or [{}])[0]
                    before = len(rejected)
                    add_candidate(groups, rejected, {
                        "authority": "FINESS",
                        "sourceId": pmej_info.get("numFinessPm"),
                        "entityType": "PMEJ",
                        "phone": phone,
                        "displayName": pmej_info.get("denominationPm") or pmej_info.get("denominationLonguePmSmsse"),
                        "city": finess_city(address, commune_labels, city_stats),
                        "postalCode": address.get("codePostal"),
                        "department": department_from_postal_code(address.get("codePostal")),
                        "category": "FINESS PMEJ",
                        "status": "ACTIVE",
                        "lastSeenDate": TODAY,
                    })
                    if normalized in required_numbers:
                        found_required.add(normalized)
                    if len(rejected) == before:
                        stats["validNumbers"] += 1
                    else:
                        stats["rejectedNumbers"] += 1
                    if not limit or added < limit:
                        added += 1
                    break
                elif phone:
                    record_invalid_french_phone(rejected, {
                        "authority": "FINESS",
                        "sourceId": pmej_info.get("numFinessPm"),
                        "phone": phone,
                    })
                    stats["rejectedNumbers"] += 1
        for ege in pmej.get("ege") or []:
            stats["examined"] += 1
            if ege.get("etatObjet") != "A":
                continue
            stats["active"] += 1
            ege_info = ege.get("informationsGeneralesEGE", {})
            for contact in ege.get("contact") or []:
                phone = ((contact or {}).get("telecom") or {}).get("telephone")
                normalized = normalize_fr_number(phone)
                if phone:
                    stats["withPhone"] += 1
                if normalized:
                    should_add = (not limit) or added < limit or normalized in required_numbers
                    if not should_add:
                        continue
                    address = (ege.get("adresse") or [{}])[0]
                    category_code = clean_text(ege.get("categorieentiteGeographiqueExercice"))
                    if not category_code:
                        rejected.append({
                            "reason": "missing_finess_category",
                            "source": "FINESS",
                            "sourceId": ege_info.get("numFinessEge"),
                        })
                        stats["rejectedNumbers"] += 1
                        continue
                    category_label = category_labels.get(category_code, "")
                    category_codes[category_code] += 1
                    if not category_label:
                        unresolved_category_codes[category_code or "<empty>"] += 1
                    before = len(rejected)
                    add_candidate(groups, rejected, {
                        "authority": "FINESS",
                        "sourceId": ege_info.get("numFinessEge"),
                        "entityType": "EGE",
                        "phone": phone,
                        "displayName": ege_info.get("nomEgeLong") or ege_info.get("nomEgeCourt"),
                        "city": finess_city(address, commune_labels, city_stats),
                        "postalCode": address.get("codePostal"),
                        "department": department_from_postal_code(address.get("codePostal")),
                        "category": category_label,
                        "categoryCode": category_code,
                        "categoryCodeSystem": FINESS_CATEGORY_CODE_SYSTEM_CANONICAL,
                        "status": "ACTIVE",
                        "lastSeenDate": TODAY,
                    })
                    if normalized in required_numbers:
                        found_required.add(normalized)
                    if len(rejected) == before:
                        stats["validNumbers"] += 1
                    else:
                        stats["rejectedNumbers"] += 1
                    if not limit or added < limit:
                        added += 1
                    break
                elif phone:
                    record_invalid_french_phone(rejected, {
                        "authority": "FINESS",
                        "sourceId": ege_info.get("numFinessEge"),
                        "phone": phone,
                    })
                    stats["rejectedNumbers"] += 1
        if limit and added >= limit and found_required == required_numbers:
            break
    stats["categoryCodes"] = [
        {
            "code": code,
            "label": category_labels.get(code, ""),
            "occurrences": count,
            "resolved": bool(category_labels.get(code)),
            "status": category_statuses.get(code, "unknown"),
        }
        for code, count in sorted(category_codes.items())
    ]
    stats["categoryCodeCount"] = len(category_codes)
    stats["unresolvedCategoryCodes"] = dict(sorted(unresolved_category_codes.items()))
    stats["cityResolution"] = {
        "fromLigneAcheminement": city_stats["fromLigneAcheminement"],
        "fromCogCommune": city_stats["fromCogCommune"],
        "unresolved": city_stats["unresolved"],
        "unresolvedCodes": dict(sorted(city_stats["unresolvedCodes"].items())),
    }
    return stats


def apply_fhf_overrides(groups, rejected, overrides_path):
    payload = read_json(overrides_path)
    count = 0
    for item in payload.get("entries", []):
        sources = item.get("sources") or []
        if not sources:
            rejected.append({"reason": "fhf_missing_source", "source": "FHF", "value": item.get("normalizedNumber", "")})
            continue
        source = sources[0]
        add_candidate(groups, rejected, {
            "authority": "FHF",
            "sourceId": source.get("sourceId"),
            "entityType": source.get("entityType") or "HOSPITAL",
            "url": source.get("url"),
            "phone": item.get("normalizedNumber"),
            "displayName": item.get("displayName"),
            "city": item.get("city"),
            "postalCode": item.get("postalCode"),
            "department": item.get("department"),
            "category": item.get("category"),
            "status": item.get("status"),
            "validated": item.get("validated") is True,
            "finessJuridique": source.get("finessJuridique"),
            "lastSeenDate": source.get("lastSeenDate") or TODAY,
        })
        if item.get("validated") is True:
            count += 1
    return count


def freeze_sources(snapshot_dir, overrides_path, dila_limit=0):
    os.makedirs(snapshot_dir, exist_ok=True)
    dila_query = urllib.parse.urlencode(
        {"where": "telephone is not null", "timezone": "Europe/Paris"}
    )
    dila_url = DILA_EXPORT + "?" + dila_query
    if dila_limit:
        dila_query = urllib.parse.urlencode(
            {"limit": dila_limit, "where": "telephone is not null"}
        )
        dila_url = DILA_API + "?" + dila_query

    category_bytes = url_bytes(FINESS_CATEGORY_CODE_SYSTEM_URL, "application/fhir+json")
    commune_bytes = url_bytes(FINESS_COMMUNE_TABS_URL, "text/plain")
    dila_bytes = url_bytes(dila_url, "application/json")
    finess_metadata_bytes = url_bytes(FINESS_DATASET_API, "application/json")
    finess_metadata = json.loads(finess_metadata_bytes.decode("utf-8-sig"))
    finess_resource = latest_finess_resource(finess_metadata)
    finess_url = finess_resource.get("url") or finess_resource.get("latest")
    if not finess_url:
        raise RuntimeError("URL FINESS json.gz absente")
    finess_bytes = url_bytes(finess_url, "application/octet-stream")
    with open(overrides_path, "rb") as handle:
        fhf_bytes = handle.read()

    files = {
        "DILA": ("dila.json", dila_bytes, dila_url, {}),
        "FINESS": (
            "finess.json.gz",
            finess_bytes,
            finess_url,
            {
                "date": clean_text(finess_resource.get("last_modified")),
                "version": clean_text(finess_resource.get("title")),
            },
        ),
        "FINESS_categories": (
            "finess_categories.json",
            category_bytes,
            FINESS_CATEGORY_CODE_SYSTEM_URL,
            {},
        ),
        "FINESS_communes": (
            "finess_communes.tabs",
            commune_bytes,
            FINESS_COMMUNE_TABS_URL,
            {},
        ),
        "FHF": (
            "fhf_overrides.json",
            fhf_bytes,
            "local:sources/official_numbers_fr_fhf_overrides.json",
            {},
        ),
    }
    source_hashes = OrderedDict(
        schemaVersion=1,
        datasetId="official_numbers_fr_sources",
        snapshotCreatedAt=datetime.now(timezone.utc).isoformat(),
        sources=OrderedDict(),
    )
    for authority, (name, payload, url, extra) in files.items():
        write_bytes(os.path.join(snapshot_dir, name), payload)
        metadata = OrderedDict(
            url=url,
            sha256=sha256_bytes(payload),
            sizeBytes=len(payload),
        )
        metadata.update(extra)
        source_hashes["sources"][authority] = metadata

    source_hashes["sources"]["FHF"].update(
        rawSha256=sha256_bytes(fhf_bytes),
        canonicalSha256=canonical_json_sha256(fhf_bytes),
    )

    category_json = json.loads(category_bytes.decode("utf-8-sig"))
    source_hashes["sources"]["FINESS_categories"].update(
        version=clean_text(category_json.get("version")),
        date=clean_text(category_json.get("date")),
    )
    commune_rows = list(
        csv.reader(io.StringIO(commune_bytes.decode("utf-8-sig")), delimiter=";")
    )
    commune_version = (
        clean_text(commune_rows[1][7])
        if len(commune_rows) > 1 and len(commune_rows[1]) > 7
        else ""
    )
    source_hashes["sources"]["FINESS_communes"].update(
        version=commune_version,
        date=commune_version,
    )
    fhf_json = json.loads(fhf_bytes.decode("utf-8-sig"))
    source_hashes["sources"]["FHF"].update(
        version=clean_text(fhf_json.get("datasetVersion")),
        date=clean_text(fhf_json.get("lastCheckedDate")),
    )
    write_json(os.path.join(snapshot_dir, "source_hashes.json"), source_hashes)
    return source_hashes


def load_frozen_sources(snapshot_dir):
    required = {
        "dila": "dila.json",
        "finess": "finess.json.gz",
        "categories": "finess_categories.json",
        "communes": "finess_communes.tabs",
        "fhf": "fhf_overrides.json",
        "hashes": "source_hashes.json",
    }
    paths = {key: os.path.join(snapshot_dir, name) for key, name in required.items()}
    missing = [path for path in paths.values() if not os.path.isfile(path)]
    if missing:
        raise RuntimeError("Sources figées incomplètes: " + ", ".join(missing))
    source_hashes = read_json(paths["hashes"]).get("sources", {})
    hash_mapping = {
        "DILA": paths["dila"],
        "FINESS": paths["finess"],
        "FINESS_categories": paths["categories"],
        "FINESS_communes": paths["communes"],
        "FHF": paths["fhf"],
    }
    for authority, path in hash_mapping.items():
        metadata = source_hashes.get(authority) or {}
        expected = metadata.get("rawSha256") or metadata.get("sha256", "")
        with open(path, "rb") as handle:
            actual = hashlib.sha256(handle.read()).hexdigest()
        if not expected or actual != expected:
            raise RuntimeError(f"SHA source figée invalide: {authority}")
    return paths


def build_entries(groups):
    entries = []
    for number in sorted(groups.keys()):
        entry = groups[number]
        entry["id"] = stable_id(number)
        entry["sources"] = sorted(
            entry["sources"],
            key=lambda source: (
                source_rank(source),
                clean_text(source.get("sourceId")),
                clean_text(source.get("authority")),
                clean_text(source.get("entityType")),
            ),
        )
        ordered = OrderedDict()
        for key in ("id", "normalizedNumber", "displayName", "city", "postalCode", "department", "category", "categoryCode", "categoryCodeSystem", "status", "dilaResolutionStatus", "sources"):
            ordered[key] = entry.get(key, "" if key != "sources" else [])
        entries.append(ordered)
    return entries


def compare(previous, new):
    prev_entries = {e.get("normalizedNumber"): e for e in previous.get("entries", [])} if previous else {}
    new_entries = {e.get("normalizedNumber"): e for e in new.get("entries", [])}
    added = sorted(set(new_entries) - set(prev_entries))
    removed = sorted(set(prev_entries) - set(new_entries))
    modified = []
    unchanged = 0
    for number in sorted(set(prev_entries) & set(new_entries)):
        changes = {}
        for field in ("displayName", "city", "postalCode", "department", "category", "categoryCode", "categoryCodeSystem", "status", "dilaResolutionStatus", "sources"):
            if prev_entries[number].get(field) != new_entries[number].get(field):
                changes[field] = {"previous": prev_entries[number].get(field), "new": new_entries[number].get(field)}
        if changes:
            modified.append({"normalizedNumber": number, "changes": changes})
        else:
            unchanged += 1
    return {
        "schemaVersion": 1,
        "datasetId": "official_numbers_fr_diff",
        "generatedAt": TODAY,
        "previousEntryCount": len(prev_entries),
        "newEntryCount": len(new_entries),
        "added": added,
        "removed": removed,
        "modified": modified,
        "unchanged": unchanged,
    }


def build_android_dataset(full_dataset):
    # Keep valid official numbers usable when an upstream source omits a label.
    # Technical FINESS labels are still rejected by guard_android_dataset.
    fallback_category = "Numéro officiel"
    compact_entries = []
    for entry in full_dataset.get("entries", []):
        if entry.get("dilaResolutionStatus") == DILA_RESOLUTION_AMBIGUOUS:
            continue
        item = OrderedDict()
        item["n"] = entry.get("normalizedNumber", "")
        item["d"] = entry.get("displayName", "")
        if entry.get("city"):
            item["c"] = entry.get("city")
        elif entry.get("department"):
            item["dep"] = entry.get("department")
        item["t"] = entry.get("category") or fallback_category
        compact_entries.append(item)
    return OrderedDict(
        schemaVersion=1,
        datasetId="official_numbers_fr",
        datasetVersion=full_dataset.get("datasetVersion"),
        countryId="FR",
        entryCount=len(compact_entries),
        entries=compact_entries,
    )


def guard_android_dataset(dataset):
    errors = []
    for entry in dataset.get("entries", []):
        category = clean_text(entry.get("t"))
        if not category:
            errors.append("empty_android_category")
            break
        if category.startswith("FINESS categorie "):
            errors.append("technical_finess_category")
            break
        if category.isdigit():
            errors.append("numeric_android_category")
            break
        if not valid_business_label(category):
            errors.append("invalid_android_category_label")
            break
    return errors


def guard(dataset, previous, large_change_explanation=""):
    errors = []
    entries = dataset.get("entries", [])
    numbers = [e.get("normalizedNumber") for e in entries]
    ids = [e.get("id") for e in entries]
    if not entries:
        errors.append("dataset_empty")
    if len(numbers) != len(set(numbers)):
        errors.append("duplicate_normalizedNumber")
    if len(ids) != len(set(ids)):
        errors.append("duplicate_id")
    if dataset.get("entryCount") != len(entries):
        errors.append("entryCount_incoherent")
    if any(not e.get("sources") for e in entries):
        errors.append("empty_sources")
    if any(
        not re.fullmatch(r"\+33[1-9]\d{8}", e.get("normalizedNumber", ""))
        for e in entries
    ):
        errors.append("invalid_normalizedNumber")
    if previous and previous.get("entries"):
        previous_count = len(previous.get("entries", []))
        new_count = len(entries)
        if new_count < previous_count * 0.8 and not large_change_explanation:
            errors.append("drop_over_20_percent")
        if new_count > previous_count * 1.5 and not large_change_explanation:
            errors.append("increase_over_50_percent")
    return errors


def main():
    parser = argparse.ArgumentParser()
    root_default = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    parser.add_argument("--root", default=root_default)
    parser.add_argument("--dila-limit", type=int, default=0, help="0 parcourt toute la source DILA")
    parser.add_argument("--finess-limit", type=int, default=0, help="0 parcourt toute la source FINESS")
    parser.add_argument(
        "--frozen-sources-dir",
        default="",
        help="Fige les sources dans ce dossier puis les relit sans nouvel accès réseau.",
    )
    args = parser.parse_args()

    root = os.path.abspath(args.root)
    overrides_path = os.path.join(root, "sources", "official_numbers_fr_fhf_overrides.json")
    full_dataset_path = os.path.join(root, "datasets", "official_numbers_fr_full.json")
    android_dataset_path = os.path.join(root, "datasets", "official_numbers_fr.json")
    gzip_dataset_path = os.path.join(root, "datasets", "official_numbers_fr.json.gz")
    report_path = os.path.join(root, "reports", "official_numbers_fr_diff.json")
    cache_dir = os.path.join(root, ".cache")

    if os.path.exists(full_dataset_path):
        previous = read_json(full_dataset_path)
    elif os.path.exists(android_dataset_path):
        previous = read_json(android_dataset_path)
    else:
        previous = None
    frozen_paths = None
    if args.frozen_sources_dir:
        if not os.path.exists(os.path.join(args.frozen_sources_dir, "source_hashes.json")):
            freeze_sources(args.frozen_sources_dir, overrides_path, args.dila_limit)
        frozen_paths = load_frozen_sources(args.frozen_sources_dir)
        overrides_path = frozen_paths["fhf"]
    overrides = read_json(overrides_path)
    required_numbers = {
        normalize_fr_number(item.get("normalizedNumber"))
        for item in overrides.get("entries", [])
        if item.get("validated") is True
    }
    required_numbers.discard(None)
    groups = OrderedDict()
    rejected = []
    frozen_categories = read_json(frozen_paths["categories"]) if frozen_paths else None
    frozen_communes = None
    if frozen_paths:
        with open(frozen_paths["communes"], "r", encoding="utf-8-sig") as handle:
            frozen_communes = handle.read()
    frozen_dila = read_json(frozen_paths["dila"]) if frozen_paths else None
    category_labels, category_statuses, category_nomenclature = load_finess_category_nomenclature(frozen_categories)
    commune_labels, commune_nomenclature = load_finess_commune_nomenclature(frozen_communes)
    dila_stats = fetch_dila(groups, rejected, args.dila_limit, frozen_dila)
    dila_resolution_stats = resolve_dila_shared_numbers(groups)
    dila_stats["resolution"] = dila_resolution_stats
    finess_stats = fetch_finess(
        groups,
        rejected,
        args.finess_limit,
        cache_dir,
        required_numbers,
        category_labels,
        category_statuses,
        commune_labels,
        frozen_paths["finess"] if frozen_paths else None,
    )
    fhf_validated = apply_fhf_overrides(groups, rejected, overrides_path)
    entries = build_entries(groups)
    final_category_codes = Counter(
        entry.get("categoryCode")
        for entry in entries
        if entry.get("categoryCode")
    )
    finess_stats["finalCategoryCodes"] = [
        {
            "code": code,
            "label": category_labels.get(code, ""),
            "occurrences": count,
            "resolved": bool(category_labels.get(code)),
            "status": category_statuses.get(code, "unknown"),
        }
        for code, count in sorted(final_category_codes.items())
    ]
    finess_stats["finalCategoryCodeCount"] = len(final_category_codes)
    full_dataset = OrderedDict(
        schemaVersion=1,
        datasetId="official_numbers_fr",
        datasetVersion=TODAY,
        countryId="FR",
        language="fr",
        sourceAuthorities=["DILA", "FINESS", "FHF"],
        lastCheckedDate=TODAY,
        entryCount=len(entries),
        entries=entries,
    )
    android_dataset = build_android_dataset(full_dataset)
    large_change_explanation = ""
    if args.dila_limit == 0 and args.finess_limit == 0:
        large_change_explanation = "Generation complete demandee: limites de test DILA/FINESS supprimees."
    errors = guard(full_dataset, previous, large_change_explanation)
    errors.extend(guard_android_dataset(android_dataset))
    if finess_stats["unresolvedCategoryCodes"]:
        errors.append("unresolved_finess_category_codes")
    diff = compare(previous or {"entries": []}, full_dataset)
    diff["generationBlocked"] = bool(errors)
    diff["guardErrors"] = errors
    diff["largeChangeExplanation"] = large_change_explanation
    diff["rejected"] = rejected
    diff["rejectedInvalidFrenchPhone"] = sorted(
        (
            {
                "source": item.get("source", ""),
                "sourceId": item.get("sourceId", ""),
                "rawValue": item.get("rawValue", ""),
                "reason": item.get("reason", ""),
            }
            for item in rejected
            if item.get("reason") == "invalid_french_phone_format"
        ),
        key=lambda item: (
            item["source"],
            item["sourceId"],
            item["rawValue"],
        ),
    )
    diff["sourceStats"] = {"DILA": dila_stats, "FINESS": finess_stats, "FHF_validated": fhf_validated}
    diff["finessCategoryNomenclature"] = category_nomenclature
    diff["finessCommuneNomenclature"] = commune_nomenclature
    diff["sourceRawCounts"] = {
        "DILA": dila_stats["validNumbers"],
        "FINESS": finess_stats["validNumbers"],
        "FHF_validated": fhf_validated,
    }
    diff["mergedDuplicates"] = sum(len(e["sources"]) - 1 for e in entries if len(e["sources"]) > 1)
    write_json(report_path, diff)
    if errors:
        raise SystemExit("Generation bloquee: " + ", ".join(errors))
    write_json(full_dataset_path, full_dataset)
    compact_payload = write_compact_json(android_dataset_path, android_dataset)
    write_gzip(gzip_dataset_path, compact_payload)
    print(json.dumps({
        "fullDataset": full_dataset_path,
        "androidDataset": android_dataset_path,
        "gzipDataset": gzip_dataset_path,
        "report": report_path,
        "entryCount": len(entries),
        "sourceStats": diff["sourceStats"],
        "rejected": len(rejected),
        "mergedDuplicates": diff["mergedDuplicates"],
        "sourceHashes": frozen_paths["hashes"] if frozen_paths else "",
    }, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
