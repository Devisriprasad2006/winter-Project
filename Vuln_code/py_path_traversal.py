"""Intentionally vulnerable scanner sample. Do not expose to user-controlled paths."""


def read_requested_file(request):
    return open(request.args["file"], encoding="utf-8").read()
