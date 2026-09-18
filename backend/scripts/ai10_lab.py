"""Fixed benign lab: uvicorn scripts.ai10_lab:app --host 127.0.0.1 --port 9000."""

from fastapi import FastAPI, Request
from fastapi.responses import Response

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@app.get("/search")
def search(request: Request) -> Response:
    if request.url.query != "q=monkey":
        return Response(status_code=404)
    return Response('<input value="monkey">', media_type="text/html")
