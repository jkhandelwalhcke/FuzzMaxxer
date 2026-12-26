"""Providers return observations. Receipts come from an external observation ledger."""
from dataclasses import dataclass
from typing import Protocol

from .contract import FLAG,ID,N,EVENT,event,obj,validate
from .storage import parse, records, sha


@dataclass(frozen=True)
class Request:
    original: dict
    candidate: bytes
    attempt: int
    diagnostic: bool = False


@dataclass(frozen=True)
class Reply:
    event: dict | None
    reason: str


class Provider(Protocol):
    def observe(self, request: Request) -> Reply: ...


class UnsupportedProvider:
    def observe(self, request: Request) -> Reply:
        return Reply(None,"no recorded capability")


REPLAY_RECORD = obj({"parent":ID,"attempt":N,"diagnostic":FLAG,"observation":EVENT},
              ("parent","attempt","diagnostic","observation"))


class RecordedExecutionProvider:
    def __init__(self, path):
        self.index = {}
        for raw in records(path):
            record = parse(raw)
            validate(record,REPLAY_RECORD)
            observation = event(record["observation"])
            key = (record["parent"],observation["input"]["sha256"],record["attempt"],record["diagnostic"])
            if key in self.index:
                raise ValueError("duplicate replay request")
            self.index[key] = observation

    def observe(self, request):
        key = (request.original["event_id"],sha(request.candidate),request.attempt,request.diagnostic)
        return Reply(self.index.get(key),"recorded receipt" if key in self.index else "record unavailable")
