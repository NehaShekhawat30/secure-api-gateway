class RequestContextMiddleware:
    """
    Resolves the real client IP once per request (respecting a trusted
    reverse proxy header when present, e.g. on Render/behind nginx) and
    stashes it on the request object so every view/signal can use
    `request.client_ip` without re-deriving it inconsistently.
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.client_ip = self._get_client_ip(request)
        return self.get_response(request)

    @staticmethod
    def _get_client_ip(request):
        forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if forwarded_for:
            # Leftmost entry is the original client per RFC 7239 convention
            # used by most proxies/load balancers.
            return forwarded_for.split(",")[0].strip()
        return request.META.get("REMOTE_ADDR")
