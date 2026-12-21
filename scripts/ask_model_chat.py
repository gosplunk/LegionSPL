"""Session-owned, short-lived chats and explicit snapshots of displayed search results."""
from collections import OrderedDict
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import json
import secrets
import threading
import time


class ChatError(ValueError):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


@dataclass
class Chat:
    owner: bytes
    used: float
    history: list = field(default_factory=list)
    results: dict = field(default_factory=OrderedDict)
    busy: bool = False


def preview_result(response):
    """Copy only public result-table rows. This function never fetches events."""
    rows = response.get("result_rows")
    if (response.get("execution_status") != "complete" or not (response.get("outcome") or {}).get("success")
            or not isinstance(rows, list) or not rows or not all(isinstance(r, dict) for r in rows)):
        return None
    keys = dict.fromkeys(k for r in rows for k in r if isinstance(k, str))
    fields = [k for k in keys if 0 < len(k.encode('utf-8')) <= 100][:12]
    if not fields:
        return None
    shown = []
    notes = []
    length = 0
    shortened = False
    for row in rows[:8]:
        values = {}
        for k in fields:
            if k not in row:
                continue
            v = row[k]
            if isinstance(v, (list, dict)):
                v = json.dumps(v, ensure_ascii=False)
            if isinstance(v, str) and len(v.encode("utf-8")) > 160:
                v = v.encode("utf-8")[:157].decode("utf-8", errors="ignore") + "…"
                shortened = True
            values[k] = v
        size = len(json.dumps(values, ensure_ascii=False).encode("utf-8"))
        if length + size > 6500:
            break
        length += size
        shown.append(values)
    if not shown:
        return None
    reported = response.get("total_rows")
    total = max(len(rows), reported) if type(reported) is int else len(rows)
    if len(shown) < total:
        notes.append(f"Showing {len(shown)} of {total} rows.")
    if len(fields) < len(keys):
        notes.append(f"Showing {len(fields)} of {len(keys)} fields.")
    if shortened:
        notes.append("Long values are shortened to 160 bytes.")
    question = str(response.get("effective_question") or response.get("question") or "")
    if len(question) > 240:
        question = question[:239] + "…"
        notes.append("The search question is abbreviated.")
    return {"question": question, "fields": fields, "rows": shown, "limit_note": " ".join(notes)}


class ChatStore:
    def __init__(self, capacity=512, ttl=7200):
        self.chats = OrderedDict()
        self.lock = threading.RLock()
        self.capacity = capacity
        self.ttl = ttl

    @staticmethod
    def _owner(session):
        if not session:
            raise ChatError("A chat session is required.", 401)
        return hashlib.sha256(session.encode()).digest()

    def create(self, session):
        owner = self._owner(session)
        with self.lock:
            while len(self.chats) >= self.capacity:
                oldest = next((key for key, chat in self.chats.items() if not chat.busy), None)
                if oldest is None:
                    raise ChatError("All chat slots are busy. Try again shortly.", 503)
                del self.chats[oldest]
            key = secrets.token_urlsafe(24)
            self.chats[key] = Chat(owner, time.monotonic())
            return key

    def _find(self, session, key):
        owner = self._owner(session)
        chat = self.chats.get(key) if isinstance(key, str) else None
        if not chat or not secrets.compare_digest(chat.owner, owner):
            raise ChatError("Chat unavailable. Start a new chat.", 404)
        now = time.monotonic()
        if now - chat.used > self.ttl and not chat.busy:
            del self.chats[key]
            raise ChatError("Chat expired. Start a new chat.", 404)
        chat.used = now
        self.chats.move_to_end(key)
        return chat

    def clear(self, session, key):
        with self.lock:
            self._find(session, key)
            del self.chats[key]

    def results(self, session, key):
        with self.lock:
            return list(reversed(self._find(session, key).results.values()))

    def remember_search(self, session, key, response):
        if not key:
            return
        with self.lock:
            try:
                chat = self._find(session, key)
            except ChatError:
                # A stale tab cannot attach to another chat or prevent delivery of its search.
                return
            preview = preview_result(response)
            if preview is None:
                return
            token = secrets.token_urlsafe(18)
            chat.results[token] = {"id": token, **preview}
            if len(chat.results) > 12:
                chat.results.popitem(last=False)
            response["attachment_id"] = token

    @contextmanager
    def turn(self, session, key, attachment_id):
        with self.lock:
            chat = self._find(session, key)
            if chat.busy:
                raise ChatError("A model answer is already in progress in this chat.", 409)
            attachment = None
            if attachment_id is not None:
                attachment = chat.results.get(attachment_id) if isinstance(attachment_id, str) else None
                if attachment is None:
                    raise ChatError("This search result is unavailable in this chat.", 404)
            history = tuple(chat.history)
            chat.busy = True
        try:
            yield chat, history, attachment
        finally:
            with self.lock:
                chat.busy = False

    def remember_answer(self, chat, question, answer, attachment):
        # Replaying either half of an attached turn can reveal source data on a later turn.
        if attachment is not None:
            return
        with self.lock:
            chat.history.extend([{"role": "user", "content": question}, {"role": "assistant", "content": answer}])
            while len(chat.history) > 12 or sum(len(m["content"].encode()) for m in chat.history) > 12000:
                del chat.history[:2]


CHATS = ChatStore()
