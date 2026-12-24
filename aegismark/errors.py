"""Public exceptions shared by the SDK and command line interface."""


class AegisMarkError(ValueError):
    """Base class for invalid watermark data or unsupported input."""


class AuthenticationError(AegisMarkError):
    """The fixed-length payload failed authentication or version checks."""


class CapacityError(AegisMarkError):
    """The carrier cannot hold the selected watermark profile."""


class DecodeError(AegisMarkError):
    """The error-correcting code encountered an uncorrectable word."""
