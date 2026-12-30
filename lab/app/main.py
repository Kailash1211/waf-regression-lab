from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

app = FastAPI(title="WAF Lab Local Test App", version="0.2.0")

PRODUCTS = [
    {"id": 1, "name": "Mechanical Keyboard", "sku": "KB-101", "price": 89.99, "category": "peripherals"},
    {"id": 2, "name": "USB-C Dock", "sku": "DK-204", "price": 129.00, "category": "accessories"},
    {"id": 3, "name": "27-inch Monitor", "sku": "MN-309", "price": 349.50, "category": "displays"},
    {"id": 4, "name": "Laptop Stand", "sku": "LS-412", "price": 45.00, "category": "accessories"},
    {"id": 5, "name": "Noise-Canceling Headset", "sku": "HS-518", "price": 199.00, "category": "audio"},
]


class LoginRequest(BaseModel):
    email: str
    password: str
    remember_me: bool = False


class CheckoutRequest(BaseModel):
    customer_email: str
    items: list[dict[str, Any]] = Field(default_factory=list)
    note: str = ""
    coupon: str | None = None
    shipping_address: dict[str, str] | None = None


class ProfileUpdateRequest(BaseModel):
    display_name: str | None = None
    bio: str = ""
    website: str = ""


class CommentRequest(BaseModel):
    product_id: int = 1
    author: str = "Anonymous"
    body: str
    rating: int = 5


class PingToolRequest(BaseModel):
    host: str


class WebhookPreviewRequest(BaseModel):
    url: str


class AnalyticsEventRequest(BaseModel):
    event: str
    referrer: str = ""
    properties: dict[str, Any] = Field(default_factory=dict)


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "waf-lab-test-app", "version": "0.2.0"}


@app.get("/api/products")
def list_products(
    category: str | None = None,
    sort: str | None = None,
    min_price: float | None = None,
    max_price: float | None = None,
) -> dict[str, Any]:
    items = list(PRODUCTS)
    if category:
        items = [p for p in items if p["category"] == category.lower()]
    if min_price is not None:
        items = [p for p in items if p["price"] >= min_price]
    if max_price is not None:
        items = [p for p in items if p["price"] <= max_price]
    if sort == "price_asc":
        items.sort(key=lambda p: p["price"])
    elif sort == "price_desc":
        items.sort(key=lambda p: p["price"], reverse=True)
    return {"count": len(items), "items": items}


@app.get("/api/products/{product_id}")
def get_product(product_id: str) -> dict[str, Any]:
    for item in PRODUCTS:
        if str(item["id"]) == product_id:
            return item
    raise HTTPException(status_code=404, detail="Product not found")


@app.get("/api/search")
def search(
    q: str = Query(default=""),
    page: int = Query(default=1, ge=1),
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, Any]:
    needle = q.lower()
    matches = [p for p in PRODUCTS if needle in p["name"].lower() or needle in p["category"].lower()]
    return {"query": q, "page": page, "limit": limit, "count": len(matches), "items": matches}


@app.post("/api/auth/login")
def login(payload: LoginRequest) -> dict[str, Any]:
    # Safe stub: never stores credentials or issues real sessions.
    return {"authenticated": True, "user": payload.email, "simulated": True}


@app.post("/api/checkout")
def checkout(payload: CheckoutRequest) -> dict[str, Any]:
    return {
        "order_id": "ORD-10042",
        "status": "accepted",
        "customer_email": payload.customer_email,
        "item_count": len(payload.items),
        "coupon": payload.coupon,
        "note": payload.note,
    }


@app.get("/api/orders/{order_id}")
def get_order(order_id: str) -> dict[str, Any]:
    return {"order_id": order_id, "status": "shipped", "simulated": True}


@app.put("/api/profile")
def update_profile(payload: ProfileUpdateRequest) -> dict[str, Any]:
    return {
        "updated": True,
        "display_name": payload.display_name,
        "bio": payload.bio,
        "website": payload.website,
    }


@app.patch("/api/profile")
def patch_profile(payload: ProfileUpdateRequest) -> dict[str, Any]:
    return {
        "patched": True,
        "display_name": payload.display_name,
        "bio": payload.bio,
        "website": payload.website,
    }


@app.delete("/api/cart/{item_id}")
def remove_cart_item(item_id: str) -> dict[str, Any]:
    return {"removed": True, "item_id": item_id}


@app.post("/api/comments")
def create_comment(payload: CommentRequest) -> dict[str, Any]:
    return {
        "comment_id": "CMT-901",
        "product_id": payload.product_id,
        "author": payload.author,
        "rating": payload.rating,
        "length": len(payload.body),
    }


@app.post("/api/analytics/event")
def analytics_event(payload: AnalyticsEventRequest) -> dict[str, Any]:
    return {"accepted": True, "event": payload.event}


@app.get("/api/redirect")
def safe_redirect(next: str = Query(default="/")) -> dict[str, Any]:
    # Deliberately safe stub: never redirects externally.
    return {"next": next, "redirected": False, "simulated": True}


@app.get("/api/files")
def get_file(path: str = Query(...)) -> dict[str, Any]:
    # Deliberately safe stub: never reads the filesystem.
    allowed = {"invoice-2026-01.pdf", "warranty.txt", "manual.pdf"}
    if path not in allowed:
        raise HTTPException(status_code=404, detail="File not found")
    return {"path": path, "available": True}


@app.post("/api/tools/ping")
def ping_tool(payload: PingToolRequest) -> dict[str, Any]:
    # Deliberately safe stub: never executes a shell command.
    return {"host": payload.host, "reachable": True, "simulated": True}


@app.post("/api/webhooks/preview")
def webhook_preview(payload: WebhookPreviewRequest) -> dict[str, Any]:
    # Deliberately safe stub: never performs outbound HTTP requests.
    return {"url": payload.url, "status": "validated", "simulated": True}
