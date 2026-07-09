from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, JSON
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func
from database import Base


# =============================================
#  USERS TABLE
# =============================================
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    first_name = Column(String, nullable=False)
    last_name = Column(String, nullable=False)
    email = Column(String, unique=True, index=True, nullable=False)
    password_hash = Column(String, nullable=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    # This creates a link: user.invoices gives you all invoices belonging to this user
    invoices = relationship("Invoice", back_populates="owner", cascade="all, delete")


# =============================================
#  INVOICES TABLE
# =============================================
class Invoice(Base):
    __tablename__ = "invoices"

    id = Column(Integer, primary_key=True, index=True)
    invoice_number = Column(String, unique=True, index=True, nullable=False)

    # FOREIGN KEY — this column links each invoice to exactly one user.
    # ForeignKey("users.id") tells PostgreSQL: this value must match
    # an existing id in the users table.
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False)

    # Bill From (sender) — stored as JSON since it's a small nested object
    sender_address = Column(JSON, nullable=False)

    # Bill To (client)
    client_name = Column(String, nullable=False)
    client_email = Column(String, nullable=False)
    client_address = Column(JSON, nullable=False)

    # Invoice details
    description = Column(String)
    created_at = Column(DateTime, nullable=False)
    payment_due = Column(DateTime, nullable=False)
    payment_terms = Column(Integer, default=30)
    status = Column(String, default="draft")  # draft | pending | paid

    # Line items — stored as JSON array: [{name, quantity, price}, ...]
    items = Column(JSON, nullable=False)
    total = Column(Float, default=0)

    # This creates a link: invoice.owner gives you the User object who owns it
    owner = relationship("User", back_populates="invoices")