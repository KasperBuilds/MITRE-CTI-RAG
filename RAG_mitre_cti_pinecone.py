#!/usr/bin/env python3
import argparse
import json
import os
import re
import sys
import time
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import ollama
from git import Repo

# Pinecone v5 SDK
from pinecone import Pinecone, ServerlessSpec

# -----------------------------
# Config
# -----------------------------
EMBEDDING_MODEL = os.environ.get("CTI_EMBED_MODEL", "nomic-embed-text")
LANGUAGE_MODEL  = os.environ.get("CTI_LLM_MODEL",  "hf.co/bartowski/Llama-3.2-1B-Instruct-GGUF")

TOP_K = int(os.environ.get("CTI_TOP_K", "6"))

DOMAINS = ["enterprise-attack", "mobile-attack", "ics-attack"]
OBJ_DIRS = [
    "attack-pattern", "intrusion-set", "malware", "tool", "campaign",
    "course-of-action", "x-mitre-tactic", "x-mitre-data-source", "x-mitre-data-component",
    "relationship"
]

# -----------------------------
# Helpers
# -----------------------------
def ensure_env(key: str) -> str:
    v = os.environ.get(key)
    if not v:
        print(f"Environment variable {key} is required.", file=sys.stderr)
        sys.exit(2)
    return v

def embed_texts(texts: List[str]) -> List[List[float]]:
    resp = ollama.embed(model=EMBEDDING_MODEL, input=texts)
    embs = resp.get("embeddings", [])
    if len(embs) != len(texts):
        raise RuntimeError("Embedding count mismatch")
    return embs

def discover_embedding_dim() -> int:
    test = ollama.embed(model=EMBEDDING_MODEL, input=["probe dim"])["embeddings"][0]
    return len(test)

def create_index_if_needed(pc: Pinecone, name: str, dim: int, cloud: str, region: str):
    existing = {i["name"] for i in pc.list_indexes()}
    if name in existing:
        return pc.Index(name)
    spec = ServerlessSpec(cloud=cloud, region=region)
    pc.create_index(name=name, dimension=dim, metric="cosine", spec=spec)
    while True:
        idxs = {i["name"]: i for i in pc.list_indexes()}
        if idxs.get(name, {}).get("status", {}).get("ready"):
            break
        time.sleep(1.0)
    return pc.Index(name)

def upsert_vectors(index, vectors: List[Dict[str, Any]]):
    batch = 100
    for i in range(0, len(vectors), batch):
        index.upsert(vectors=vectors[i:i+batch])

def stix_time(obj: Dict[str, Any]) -> str:
    return obj.get("modified") or obj.get("created") or ""

def external_id(obj: Dict[str, Any]) -> Optional[str]:
    # ATT&CK IDs live in external_references[].external_id
    for ref in obj.get("external_references", []) or []:
        eid = ref.get("external_id")
        if eid and re.match(r"^(T|S|M|G)\d", eid):
            return eid
    return None

def name_and_aliases(obj: Dict[str, Any]) -> Tuple[str, List[str]]:
    name = obj.get("name", "").strip()
    aliases = obj.get("aliases") or obj.get("x_mitre_aliases") or []
    if name and name not in aliases:
        aliases = [name] + aliases
    return name, aliases

def kill_chains(obj: Dict[str, Any]) -> str:
    phases = obj.get("kill_chain_phases") or []
    vals = [f"{p.get('kill_chain_name')}::{p.get('phase_name')}" for p in phases]
    return ", ".join(v for v in vals if v and "mitre-attack" in v)

def list_to_lines(label: str, xs: Optional[List[str]]) -> str:
    if not xs:
        return ""
    return f"{label}: " + ", ".join(xs) + "\n"

def build_text_for_object(obj: Dict[str, Any], otype: str, domain: str) -> str:
    nm, aliases = name_and_aliases(obj)
    eid = external_id(obj) or ""
    desc = obj.get("description", "") or ""
    det = obj.get("x_mitre_detection", "") or ""
    plat = obj.get("x_mitre_platforms", []) or []
    perms = obj.get("x_mitre_permissions_required", []) or []
    ds = obj.get("x_mitre_data_sources", []) or []
    dc = obj.get("x_mitre_data_components", []) or []
    kc = kill_chains(obj)
    tactics = [p.get("phase_name") for p in obj.get("kill_chain_phases", []) or [] if p.get("kill_chain_name") == "mitre-attack"]

    header = f"{domain} | {otype} {eid} | {nm}".strip()
    body = ""
    if desc:
        body += desc.strip() + "\n"
    if det:
        body += "Detection: " + det.strip() + "\n"
    body += list_to_lines("Aliases", aliases)
    body += list_to_lines("Platforms", plat)
    body += list_to_lines("Permissions", perms)
    body += list_to_lines("Data Sources", ds)
    body += list_to_lines("Data Components", dc)
    if kc:
        body += f"Kill Chain: {kc}\n"
    if tactics:
        body += list_to_lines("Tactics", tactics)
    return f"{header}\n{body}".strip()

def scan_stix_bundles(cti_path: str) -> Tuple[List[Dict[str, Any]], Dict[str, Dict[str, Any]]]:
    """
    Returns (objects, relationships_by_source) where objects are normalized items to embed,
    and relationships_by_source maps source_ref -> List[(relationship_type, target_ref)]
    """
    objects: List[Dict[str, Any]] = []
    rels: Dict[str, List[Tuple[str, str]]] = {}

    for domain in DOMAINS:
        dpath = Path(cti_path) / domain
        if not dpath.exists():
            continue
        for objdir in OBJ_DIRS:
            jpath = dpath / objdir
            if not jpath.exists():
                continue
            for fp in jpath.glob("*.json"):
                try:
                    data = json.load(open(fp, "r", encoding="utf-8"))
                except Exception:
                    continue
                bundle_objs = data.get("objects", [])
                for obj in bundle_objs:
                    otype = obj.get("type")
                    if otype == "relationship":
                        src = obj.get("source_ref")
                        tgt = obj.get("target_ref")
                        reltype = obj.get("relationship_type", "")
                        if src and tgt:
                            rels.setdefault(src, []).append((reltype, tgt))
                        continue
                    if otype not in {
                        "attack-pattern", "intrusion-set", "malware", "tool",
                        "campaign", "course-of-action", "x-mitre-tactic",
                        "x-mitre-data-source", "x-mitre-data-component"
                    }:
                        continue
                    stix_id = obj.get("id", "")
                    text = build_text_for_object(obj, otype, domain)
                    nm, aliases = name_and_aliases(obj)
                    eid = external_id(obj) or ""
                    objects.append({
                        "text": text,
                        "domain": domain,
                        "type": otype,
                        "name": nm,
                        "aliases": aliases,
                        "stix_id": stix_id,
                        "ext_id": eid,
                        "time": stix_time(obj),
                        "raw": obj,
                    })
    return objects, rels

def filter_objects(objs: List[Dict[str, Any]], domain: Optional[str], otype: Optional[str], ext_id: Optional[str], name_query: Optional[str]) -> List[Dict[str, Any]]:
    out = []
    for o in objs:
        if domain and o["domain"] != domain:
            continue
        if otype and o["type"] != otype:
            continue
        if ext_id and o["ext_id"] != ext_id:
            continue
        if name_query:
            nq = name_query.lower()
            if nq not in o["name"].lower() and not any(nq in a.lower() for a in o.get("aliases", [])):
                continue
        out.append(o)
    return out

def format_citation(rec: Dict[str, Any]) -> str:
    return f"{rec['domain']} | {rec['type']} {rec.get('ext_id','')} | {rec.get('name','')}".strip()

def build_context_lines(records: List[Dict[str, Any]]) -> List[str]:
    lines = []
    for r in records:
        lines.append(f"[{format_citation(r)}] {r['text']}")
    return lines

# -----------------------------
# Pinecone integration
# -----------------------------
def pinecone_index(api_key: str, name: str, cloud: str, region: str, dim: Optional[int] = None):
    pc = Pinecone(api_key=api_key)
    if dim is not None:
        idx = create_index_if_needed(pc, name, dim, cloud, region)
    else:
        idx = pc.Index(name)
    return pc, idx

def upsert_objects(index, objs: List[Dict[str, Any]]):
    vectors = []
    # Embed in batches
    batch = 64
    for i in range(0, len(objs), batch):
        texts = [o["text"] for o in objs[i:i+batch]]
        embs = embed_texts(texts)
        for o, e in zip(objs[i:i+batch], embs):
            vectors.append({
                "id": o.get("stix_id") or str(uuid.uuid4()),
                "values": e,
                "metadata": {
                    "text": o["text"],
                    "domain": o["domain"],
                    "type": o["type"],
                    "name": o["name"],
                    "ext_id": o["ext_id"],
                    "aliases": ", ".join(o.get("aliases", [])),
                }
            })
    upsert_vectors(index, vectors)

def pine_query(index, query: str, top_k: int, domain: Optional[str], otype: Optional[str], ext_id: Optional[str], name_query: Optional[str]):
    qvec = embed_texts([query])[0]
    # Build filter
    flt: Dict[str, Any] = {}
    if domain:
        flt["domain"] = {"$eq": domain}
    if otype:
        flt["type"] = {"$eq": otype}
    if ext_id:
        flt["ext_id"] = {"$eq": ext_id}
    # Pinecone cannot do contains on arrays unless using namespaces, so we skip alias filtering here
    res = index.query(vector=qvec, top_k=top_k, include_metadata=True, filter=flt if flt else None)
    out = []
    for m in res["matches"]:
        md = m["metadata"]
        # local post-filter name/alias if provided
        if name_query:
            nq = name_query.lower()
            al = md.get("aliases", "").lower()
            nm = md.get("name", "").lower()
            if nq not in nm and nq not in al:
                continue
        out.append({
            "text": md["text"],
            "domain": md["domain"],
            "type": md["type"],
            "name": md.get("name", ""),
            "ext_id": md.get("ext_id", ""),
            "score": m.get("score", 0.0),
        })
    return out

# -----------------------------
# CLI ops
# -----------------------------
def main():
    ap = argparse.ArgumentParser(description="MITRE/cti Pinecone-backed RAG")
    ap.add_argument("--init-index", type=str, help="Create Pinecone index with discovered embedding dimension")
    ap.add_argument("--cloud", type=str, default="aws", help="Pinecone serverless cloud: aws or gcp")
    ap.add_argument("--region", type=str, default="us-east-1", help="Pinecone serverless region")
    ap.add_argument("--index", type=str, help="Pinecone index name to use")
    ap.add_argument("--clone", action="store_true", help="Clone the mitre/cti repo to --repo-path")
    ap.add_argument("--repo-path", type=str, default="./cti", help="Local path for the mitre/cti repo")
    ap.add_argument("--build", action="store_true", help="Parse and upsert MITRE/cti content into Pinecone")
    ap.add_argument("--domain", type=str, choices=DOMAINS, help="Restrict to a domain when querying")
    ap.add_argument("--type", dest="otype", type=str, help="Restrict to a STIX object type, e.g., attack-pattern, intrusion-set")
    ap.add_argument("--id", dest="ext_id", type=str, help="Filter or query a specific external ATT&CK ID, e.g., T1059, G0007")
    ap.add_argument("--name", dest="name_query", type=str, help="Name or alias contains filter")
    ap.add_argument("--ask", type=str, help="Ask a question over the corpus")
    ap.add_argument("--neighbors", action="store_true", help="Show related objects for --id using local relationship map")
    ap.add_argument("--model", dest="override_model", type=str, help="Override LLM model for chat")
    args = ap.parse_args()

    # Pinecone init if needed
    if args.init_index:
        dim = discover_embedding_dim()
        print(f"Discovered embedding dimension: {dim}")
        api_key = ensure_env("PINECONE_API_KEY")
        pc, idx = pinecone_index(api_key, args.init_index, args.cloud, args.region, dim)
        print(f"✅ Index '{args.init_index}' is ready in {args.cloud}:{args.region}.")
        if not (args.build or args.ask or args.clone):
            return

    index_name = args.index or args.init_index
    if (args.build or args.ask) and not index_name:
        print("Provide --index or --init-index.", file=sys.stderr)
        sys.exit(2)

    # Clone repo if requested
    if args.clone:
        rpath = Path(args.repo_path)
        if rpath.exists() and any(rpath.iterdir()):
            print(f"[info] Repo path {rpath} already exists and is non-empty; skipping clone.")
        else:
            print(f"Cloning mitre/cti into {rpath} ...")
            Repo.clone_from("https://github.com/mitre/cti.git", rpath)

    # Build
    if args.build:
        rpath = Path(args.repo_path)
        if not rpath.exists():
            print(f"Repo path {rpath} not found. Use --clone or set --repo-path.", file=sys.stderr)
            sys.exit(2)
        print("Scanning STIX bundles...")
        objs, rels = scan_stix_bundles(str(rpath))
        print(f"Found {len(objs)} objects to embed.")
        api_key = ensure_env("PINECONE_API_KEY")
        pc, idx = pinecone_index(api_key, index_name, args.cloud, args.region)
        print("Embedding and upserting to Pinecone...")
        upsert_objects(idx, objs)
        # save relationships locally for neighbor lookup
        with open("mitre_relationships.json", "w", encoding="utf-8") as f:
            json.dump(rels, f)
        print("✅ Build complete. Relationships saved to mitre_relationships.json")

    # Ask
    if args.ask:
        api_key = ensure_env("PINECONE_API_KEY")
        pc, idx = pinecone_index(api_key, index_name, args.cloud, args.region)
        matches = pine_query(idx, args.ask, TOP_K, args.domain, args.otype, args.ext_id, args.name_query)
        if not matches:
            print("No matches found.")
            return
        print("Retrieved knowledge:")
        for m in matches:
            print(f" - {m['domain']} | {m['type']} {m.get('ext_id','')} | {m.get('name','')}  (score={m['score']:.3f})")
        ctx_lines = build_context_lines(matches)
        sys_prompt = (
            "You are an ATT&CK-savvy CTI assistant. Answer strictly from the context. "
            "Include inline citations like [domain | type ID | name]. If unclear, say so.\n"
            "Context:\n" + "\n".join(" - " + ln for ln in ctx_lines)
        )
        model_name = args.override_model or os.environ.get("CTI_LLM_MODEL") or LANGUAGE_MODEL
        stream = ollama.chat(
            model=model_name,
            messages=[
                {"role": "system", "content": sys_prompt},
                {"role": "user", "content": args.ask},
            ],
            stream=True,
        )
        print("\nAnswer:")
        for part in stream:
            msg = part.get("message", {}).get("content", "")
            if msg:
                print(msg, end="", flush=True)
        print()

    # Neighbors: offline via local file
    if args.neighbors:
        if not args.ext_id:
            print("Provide --id like T1059 for neighbors lookup.", file=sys.stderr)
            sys.exit(2)
        rels_path = Path("mitre_relationships.json")
        if not rels_path.exists():
            print("mitre_relationships.json not found. Run --build first.", file=sys.stderr)
            sys.exit(2)
        # To find STIX ID by external ID we need a small reverse map; rescan lightweight
        rpath = Path(args.repo_path)
        objs, rels = scan_stix_bundles(str(rpath))
        eid_to_sid = {o["ext_id"]: o["stix_id"] for o in objs if o.get("ext_id")}
        sid = eid_to_sid.get(args.ext_id)
        if not sid:
            print(f"Could not find STIX object for external id {args.ext_id}.", file=sys.stderr)
            sys.exit(2)
        rmap = json.load(open(rels_path, "r", encoding="utf-8"))
        neighbors = rmap.get(sid, [])
        print(f"Neighbors for {args.ext_id} ({sid}):")
        # Pretty print a few
        tid_to_obj = {o["stix_id"]: o for o in objs}
        for reltype, tgt in neighbors[:50]:
            obj = tid_to_obj.get(tgt)
            if not obj:
                continue
            print(f" - {reltype:20s} -> {obj['domain']} | {obj['type']} {obj.get('ext_id','')} | {obj.get('name','')}")

if __name__ == "__main__":
    main()
