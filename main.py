from fastapi import FastAPI, Depends, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session
from sqlalchemy import func
from passlib.context import CryptContext
from jose import JWTError, jwt
from datetime import datetime, timedelta
import random
import string
from dotenv import load_dotenv
import os
from fastapi import Response

load_dotenv()
from database import engine, get_db, Base
from models import User, Invoice
import schemas

# =============================================
#  SETUP
# =============================================

# Creates the actual tables in PostgreSQL based on models.py
# (only creates them if they don't already exist)
Base.metadata.create_all(bind=engine)

app = FastAPI()

# CORS — allows your frontend (running from a file or different port)
# to actually talk to this backend. Without this, browsers block the requests.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

@app.options("/{path:path}")
async def preflight(path: str):
    return Response(
        status_code=204,
        headers={
            "Access-Control-Allow-Origin": "http://127.0.0.1:5500",
            "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
            "Access-Control-Allow-Headers": "Authorization,Content-Type",
            "Access-Control-Allow-Credentials": "true",
        },
    )

# Password hashing setup
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# JWT settings
SECRET_KEY = "change-this-to-something-random-and-secret"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60 * 24 * 7  # 7 days

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="auth/log in")


# =============================================
#  HELPER FUNCTIONS
# =============================================

def hash_password(password: str) -> str:
    # bcrypt has a hard limit of 72 bytes — truncate safely before hashing
    return pwd_context.hash(password[:72])


def verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password[:72], hashed_password)


def create_access_token(data: dict):
    to_encode = data.copy()
    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def generate_invoice_number() -> str:
    letters = "".join(random.choices(string.ascii_uppercase, k=2))
    numbers = "".join(random.choices(string.digits, k=4))
    return f"{letters}{numbers}"


# This function runs automatically on any route that depends on it.
# It reads the token from the request, decodes it, and returns the
# matching User from the database — or raises a 401 if anything is wrong.
def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Could not validate credentials",
    )
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id: int = payload.get("user_id")
        if user_id is None:
            raise credentials_exception
    except JWTError:
        raise credentials_exception

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise credentials_exception
    return user


# =============================================
#  AUTH ROUTES
# ============================================= 

@app.post("/auth/register", response_model=schemas.UserOut)
def register(user_data: schemas.UserCreate, db: Session = Depends(get_db)):
    # Check if email already taken
    existing = db.query(User).filter(User.email == user_data.email).first()
    if existing:
        raise HTTPException(status_code=400, detail="Email already registered")

    new_user = User(
        first_name=user_data.first_name,
        last_name=user_data.last_name,
        email=user_data.email,
        password_hash=hash_password(user_data.password),
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    return new_user


@app.post("/auth/login", response_model=schemas.Token)
def login(credentials: schemas.UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == credentials.email).first()

    if not user or not verify_password(credentials.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    token = create_access_token({"user_id": user.id})
    return {"access_token": token, "token_type": "bearer", "user": user}


@app.post("/auth/logout")
def logout():
    # JWT logout is handled client-side (frontend just deletes the token).
    # This endpoint exists for completeness / future blacklisting if needed.
    return {"message": "Logged out successfully"}


# =============================================
#  INVOICE ROUTES
# =============================================

@app.get("/invoices", response_model=list[schemas.InvoiceOut])
def get_invoices(
    status: str | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    query = db.query(Invoice).filter(Invoice.user_id == current_user.id)
    if status:
        query = query.filter(Invoice.status == status)
    return query.order_by(Invoice.created_at.desc()).all()


@app.get("/invoices/{invoice_id}", response_model=schemas.InvoiceOut)
def get_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    invoice = db.query(Invoice).filter(
        Invoice.id == invoice_id,
        Invoice.user_id == current_user.id
    ).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")
    return invoice


@app.post("/invoices", response_model=schemas.InvoiceOut)
def create_invoice(
    invoice_data: schemas.InvoiceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    new_invoice = Invoice(
        invoice_number=generate_invoice_number(),
        user_id=current_user.id,
        sender_address=invoice_data.sender_address.dict(),
        client_name=invoice_data.client_name,
        client_email=invoice_data.client_email,
        client_address=invoice_data.client_address.dict(),
        description=invoice_data.description,
        created_at=invoice_data.created_at,
        payment_due=invoice_data.payment_due,
        payment_terms=invoice_data.payment_terms,
        status=invoice_data.status,
        items=[item.dict() for item in invoice_data.items],
        total=invoice_data.total,
    )
    db.add(new_invoice)
    db.commit()
    db.refresh(new_invoice)
    return new_invoice


@app.put("/invoices/{invoice_id}", response_model=schemas.InvoiceOut)
def update_invoice(
    invoice_id: int,
    invoice_data: schemas.InvoiceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    invoice = db.query(Invoice).filter(
        Invoice.id == invoice_id,
        Invoice.user_id == current_user.id
    ).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")

    invoice.sender_address = invoice_data.sender_address.dict()
    invoice.client_name = invoice_data.client_name
    invoice.client_email = invoice_data.client_email
    invoice.client_address = invoice_data.client_address.dict()
    invoice.description = invoice_data.description
    invoice.created_at = invoice_data.created_at
    invoice.payment_due = invoice_data.payment_due
    invoice.payment_terms = invoice_data.payment_terms
    invoice.status = invoice_data.status
    invoice.items = [item.dict() for item in invoice_data.items]
    invoice.total = invoice_data.total

    db.commit()
    db.refresh(invoice)
    return invoice


@app.patch("/invoices/{invoice_id}/status", response_model=schemas.InvoiceOut)
def update_status(
    invoice_id: int,
    status_data: schemas.StatusUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    invoice = db.query(Invoice).filter(
        Invoice.id == invoice_id,
        Invoice.user_id == current_user.id
    ).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")

    invoice.status = status_data.status
    db.commit()
    db.refresh(invoice)
    return invoice


@app.delete("/invoices/{invoice_id}")
def delete_invoice(
    invoice_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    invoice = db.query(Invoice).filter(
        Invoice.id == invoice_id,
        Invoice.user_id == current_user.id
    ).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")

    db.delete(invoice)
    db.commit()
    return {"message": "Invoice deleted"}

# =============================================
#  ADMIN ROUTES
# =============================================

@app.get("/admin/stats")
def admin_stats(db: Session = Depends(get_db)):
    total_users = db.query(User).count()
    total_invoices = db.query(Invoice).count()
    paid = db.query(Invoice).filter(Invoice.status == "paid").count()
    pending = db.query(Invoice).filter(Invoice.status == "pending").count()
    draft = db.query(Invoice).filter(Invoice.status == "draft").count()
    total_revenue = db.query(func.sum(Invoice.total)).filter(Invoice.status == "paid").scalar() or 0
    pending_revenue = db.query(func.sum(Invoice.total)).filter(Invoice.status == "pending").scalar() or 0
    return {
        "total_users": total_users,
        "total_invoices": total_invoices,
        "paid": paid,
        "pending": pending,
        "draft": draft,
        "total_revenue": total_revenue,
        "pending_revenue": pending_revenue,
    }


@app.get("/admin/users")
def admin_users(db: Session = Depends(get_db)):
    users = db.query(User).all()
    result = []
    for user in users:
        invoice_count = db.query(Invoice).filter(Invoice.user_id == user.id).count()
        total_revenue = db.query(func.sum(Invoice.total)).filter(
            Invoice.user_id == user.id,
            Invoice.status == "paid"
        ).scalar() or 0
        result.append({
            "id": user.id,
            "first_name": user.first_name,
            "last_name": user.last_name,
            "email": user.email,
            "invoice_count": invoice_count,
            "total_revenue": total_revenue,
            "joined": user.created_at.strftime("%d %b %Y") if user.created_at else "—",
        })
    return result


@app.get("/admin/invoices")
def admin_invoices(db: Session = Depends(get_db)):
    invoices = db.query(Invoice).order_by(Invoice.created_at.desc()).all()
    result = []
    for inv in invoices:
        owner = db.query(User).filter(User.id == inv.user_id).first()
        result.append({
            "id": inv.id,
            "invoice_number": inv.invoice_number,
            "client_name": inv.client_name,
            "client_email": inv.client_email,
            "status": inv.status,
            "total": inv.total,
            "created_at": inv.created_at.strftime("%d %b %Y") if inv.created_at else "—",
            "payment_due": inv.payment_due.strftime("%d %b %Y") if inv.payment_due else "—",
            "owner_name": f"{owner.first_name} {owner.last_name}" if owner else "—",
            "owner_email": owner.email if owner else "—",
        })
    return result


# Admin delete user
@app.delete("/admin/users/{user_id}")
def admin_delete_user(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    db.delete(user)
    db.commit()
    return {"message": "User deleted"}


# Admin delete invoice
@app.delete("/admin/invoices/{invoice_id}")
def admin_delete_invoice(invoice_id: int, db: Session = Depends(get_db)):
    invoice = db.query(Invoice).filter(Invoice.id == invoice_id).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")
    db.delete(invoice)
    db.commit()
    return {"message": "Invoice deleted"}


# Admin update invoice status
@app.patch("/admin/invoice-status/{invoice_id}")
def admin_update_status(invoice_id: int, status_data: schemas.StatusUpdate, db: Session = Depends(get_db)):
    invoice = db.query(Invoice).filter(Invoice.id == invoice_id).first()
    if not invoice:
        raise HTTPException(status_code=404, detail="Invoice not found")
    invoice.status = status_data.status
    db.commit()
    db.refresh(invoice)
    return invoice