"""HTTP-facing application exceptions."""


class ApiError(Exception):
    """Exception carrying an HTTP status code and client-facing message.

    :ivar status: HTTP status code returned to the client.
    :vartype status: int
    :ivar message: Safe message exposed in the API response.
    :vartype message: str
    """

    def __init__(self, status, message):
        """Create an API error with its response status and message.

        :param status: HTTP status code returned to the client.
        :type status: int
        :param message: Safe, client-facing error message.
        :type message: str
        """
        self.status = status
        self.message = message
        super().__init__(message)
