from pydantic import BaseModel, EmailStr
from typing import List, Optional
from datetime import datetime


# =============================================
#  AUTH SCHEMAS
# =============================================

# What the frontend sends when registering
class UserCreate(BaseModel):
    first_name: str
    last_name: str
    email: EmailStr
    password: str


# What the frontend sends when logging in
class UserLogin(BaseModel):
    email: EmailStr
    password: str


# What we send back about a user (never includes password_hash)
class UserOut(BaseModel):
    id: int
    first_name: str
    last_name: str
    email: str

    class Config:
        from_attributes = True  # lets Pydantic read this directly from a SQLAlchemy model


# What we send back after a successful login
class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


# =============================================
#  INVOICE SCHEMAS
# =============================================

class Address(BaseModel):
    street: str
    city: str
    postcode: str
    country: str


class InvoiceItem(BaseModel):
    name: str
    quantity: float
    price: float


# What the frontend sends when creating/updating an invoice
class InvoiceCreate(BaseModel):
    sender_address: Address
    client_name: str
    client_email: EmailStr
    client_address: Address
    description: Optional[str] = ""
    created_at: datetime
    payment_due: datetime
    payment_terms: int = 30
    status: str = "draft"
    items: List[InvoiceItem]
    total: float


# For the PATCH /status endpoint — just updating status
class StatusUpdate(BaseModel):
    status: str  # "draft" | "pending" | "paid"


# What we send back for a single invoice
class InvoiceOut(BaseModel):
    id: int
    invoice_number: str
    user_id: int
    sender_address: dict
    client_name: str
    client_email: str
    client_address: dict
    description: Optional[str]
    created_at: datetime
    payment_due: datetime
    payment_terms: int
    status: str
    items: list
    total: float

    class Config:
        from_attributes = True