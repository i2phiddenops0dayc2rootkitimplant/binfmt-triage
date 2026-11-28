"""Errors raised by the triage pipeline."""


class TriageError(Exception):
    """Base error for triage operations."""


class UsageError(TriageError):
    """Bad command line or configuration value."""


class PathEscapeError(UsageError):
    """A requested path resolves outside the explicit --root directory."""


class UnsupportedFormatError(TriageError):
    """The input is not an ELF or PE file."""


class MalformedFileError(TriageError):
    """The input has a recognized magic but invalid internal structures."""
