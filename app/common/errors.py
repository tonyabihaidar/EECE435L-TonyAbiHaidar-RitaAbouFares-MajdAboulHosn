"""HTTP-facing application exceptions."""
class ApiError(Exception):
    """Exception carrying an HTTP status code and client-facing message."""

    def __init__(self, status, message):
        """Create an API error with its response status and message."""
        self.status = status
        self.message = message
        super().__init__(message)
