#!/usr/bin/env python3
"""Refresh the optional local source embedding index from the environment profile."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from domain_embedding_retrieval import (
    build_domain_documents, domain_index_path, load_domain_index,
    observed_model_digest, valid_embedding,
)
from environment_profile import PROFILE_PATH_DEFAULT, attach_semantics, load_environment_profile
from retrieval_eligibility import inference_record_eligible


def _documents(profile_path):
    profile = load_environment_profile(profile_path)
    if not isinstance(profile.get("indexes"), list):
        raise ValueError("No complete environment index list is available")
    return build_domain_documents(attach_semantics(profile))


def _write_snapshot(path, snapshot):
    fd, temporary = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            json.dump(snapshot, output, indent=2, allow_nan=False)
            output.write("\n")
            output.flush()
            try:
                original_mode = stat.S_IMODE(path.stat().st_mode)
            except FileNotFoundError:
                original_mode = None
            if original_mode is not None:
                os.chmod(temporary, original_mode)
            os.fsync(output.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _fill_vectors(docs, model, digest, previous, endpoint):
    from spl_embedding_rag import embed_texts

    reusable = {}
    if previous.get("model_digest") == digest and previous.get("model") == model:
        for item in previous.get("documents", []):
            if inference_record_eligible(item) and valid_embedding(item.get("embedding")):
                reusable[(item.get("index"), item.get("sourcetype"), item.get("text"))] = item["embedding"]
    changed = []
    for doc in docs:
        key = (doc["index"], doc["sourcetype"], doc["text"])
        if key in reusable:
            doc["embedding"] = reusable[key]
        else:
            changed.append(doc)
    if changed:
        vectors = embed_texts([doc["text"] for doc in changed], model=model, endpoint=endpoint)
        if len(vectors) != len(changed) or not all(valid_embedding(v) for v in vectors):
            raise ValueError("Incomplete embedding response")
        for doc, vector in zip(changed, vectors):
            doc["embedding"] = vector
        if observed_model_digest(model, endpoint=endpoint) != digest:
            raise ValueError("Embedding model changed during refresh")
    if len({len(doc["embedding"]) for doc in docs}) > 1:
        raise ValueError("Inconsistent embedding dimensions")
    return len(changed)


def refresh(profile_path, path, model, skip_embed, *, allow_offline=False):
    path.parent.mkdir(parents=True, exist_ok=True)
    # Read the latest profile inside the lock so queued builders cannot publish an earlier snapshot.
    with path.with_suffix(path.suffix + ".lock").open("a+b") as lock:
        if os.name == "nt":
            import msvcrt
            lock.seek(0)
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX)
        docs = _documents(profile_path)
        previous = load_domain_index(path=path)
        digest = None
        generated = 0
        if docs and not skip_embed:
            from spl_embedding_rag import embedding_endpoint

            try:
                endpoint = embedding_endpoint()
                digest = observed_model_digest(model, endpoint=endpoint)
                if not digest:
                    raise ValueError("Could not identify the installed Ollama embedding model")
                generated = _fill_vectors(docs, model, digest, previous, endpoint)
            except (OSError, ValueError) as exc:
                if not allow_offline:
                    raise
                old_docs = previous.get("documents")
                if isinstance(old_docs, list):
                    usable = sum(inference_record_eligible(d) and valid_embedding(d.get("embedding"))
                                 for d in old_docs)
                    if usable:
                        print(f"Retained prior embedding snapshot: {exc}", file=sys.stderr)
                        return {**previous, "document_count": len(old_docs), "embedded_count": usable}, 0
                print(f"Publishing domain metadata without embeddings: {exc}", file=sys.stderr)
                digest = None
                for doc in docs:
                    doc.pop("embedding", None)
        snapshot = {"model": model, "model_digest": digest, "document_count": len(docs),
                    "embedded_count": sum("embedding" in doc for doc in docs), "documents": docs}
        if all(previous.get(k) == value for k, value in snapshot.items()):
            return snapshot, generated
        _write_snapshot(path, {**snapshot, "timestamp_utc": datetime.now(timezone.utc).isoformat()})
    return snapshot, generated


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(domain_index_path()))
    parser.add_argument("--profile-path", default=str(PROFILE_PATH_DEFAULT))
    parser.add_argument("--model", default="nomic-embed-text")
    parser.add_argument("--dry-run", action="store_true", help="Build document list without embedding")
    parser.add_argument("--skip-embed", action="store_true", help="Publish metadata only, without calling Ollama")
    parser.add_argument("--allow-offline", action="store_true",
                        help="Keep a usable previous snapshot on encoder failure, or publish metadata on first build")
    args = parser.parse_args()
    try:
        if args.dry_run:
            docs = _documents(args.profile_path)
            print(json.dumps({"timestamp_utc": datetime.now(timezone.utc).isoformat(),
                              "document_count": len(docs), "documents": docs[:5]}, indent=2))
            return 0
        payload, generated = refresh(args.profile_path, Path(args.out), args.model, args.skip_embed, allow_offline=args.allow_offline)
    except (OSError, ValueError) as exc:
        print(f"Domain embedding index not replaced: {exc}", file=sys.stderr)
        return 1
    print(f"documents={payload['document_count']} embedded={payload['embedded_count']} "
          f"generated={generated} out={args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
