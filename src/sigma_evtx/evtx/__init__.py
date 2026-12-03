"""Dependency-free EVTX (Windows XML Event Log) reader and writer.

Originally written for evtx-triage (https://github.com/DaveyD347/evtx-triage).
"""

from .reader import EvtxError, EvtxReader, Record, record_to_dict
from .writer import EvtxWriter, WriterEvent

__all__ = ["EvtxError", "EvtxReader", "EvtxWriter", "Record", "WriterEvent", "record_to_dict"]
