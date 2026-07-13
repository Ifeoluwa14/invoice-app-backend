from flask import Flask, request, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import JWTManager, create_access_token, jwt_required, get_jwt_identity
from flask_cors import CORS
from passlib.context import CryptContext
from datetime import datetime, timedelta
from dotenv import load_dotenv
import random
import string
import os

# Load environment variables
load_dotenv()

# =============================================
#  APP SETUP
# =============================================
app = Flask(__name__)
CORS(app)

app.config['SQLALCHEMY_DATABASE_URI'] = os.getenv('DATABASE_URL')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = os.getenv('SECRET_KEY', 'fallback-secret')
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(days=7)

db = SQLAlchemy(app)
jwt = JWTManager(app)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


# =============================================
#  DATABASE MODELS
# =============================================
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    first_name = db.Column(db.String, nullable=False)
    last_name = db.Column(db.String, nullable=False)
    email = db.Column(db.String, unique=True, nullable=False)
    password_hash = db.Column(db.String, nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    invoices = db.relationship('Invoice', backref='owner', cascade='all, delete', lazy=True)


class Invoice(db.Model):
    __tablename__ = 'invoices'
    id = db.Column(db.Integer, primary_key=True)
    invoice_number = db.Column(db.String, unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'), nullable=False)
    sender_address = db.Column(db.JSON, nullable=False)
    client_name = db.Column(db.String, nullable=False)
    client_email = db.Column(db.String, nullable=False)
    client_address = db.Column(db.JSON, nullable=False)
    description = db.Column(db.String)
    created_at = db.Column(db.DateTime, nullable=False)
    payment_due = db.Column(db.DateTime, nullable=False)
    payment_terms = db.Column(db.Integer, default=30)
    status = db.Column(db.String, default='draft')
    items = db.Column(db.JSON, nullable=False)
    total = db.Column(db.Float, default=0)


with app.app_context():
    db.create_all()


# =============================================
#  HELPER FUNCTIONS
# =============================================
def hash_password(password):
    return pwd_context.hash(password[:72])


def verify_password(plain, hashed):
    return pwd_context.verify(plain[:72], hashed)


def generate_invoice_number():
    letters = ''.join(random.choices(string.ascii_uppercase, k=2))
    numbers = ''.join(random.choices(string.digits, k=4))
    return f"{letters}{numbers}"


def invoice_to_dict(inv):
    return {
        'id': inv.id,
        'invoice_number': inv.invoice_number,
        'user_id': inv.user_id,
        'sender_address': inv.sender_address,
        'client_name': inv.client_name,
        'client_email': inv.client_email,
        'client_address': inv.client_address,
        'description': inv.description,
        'created_at': inv.created_at.isoformat() if inv.created_at else None,
        'payment_due': inv.payment_due.isoformat() if inv.payment_due else None,
        'payment_terms': inv.payment_terms,
        'status': inv.status,
        'items': inv.items,
        'total': inv.total,
    }


# =============================================
#  AUTH ROUTES
# =============================================
@app.route('/auth/register', methods=['POST'])
def register():
    data = request.get_json()
    if not data:
        return jsonify({'detail': 'No data provided'}), 400
    if not all(k in data for k in ['first_name', 'last_name', 'email', 'password']):
        return jsonify({'detail': 'Missing required fields'}), 400
    existing = User.query.filter_by(email=data['email']).first()
    if existing:
        return jsonify({'detail': 'Email already registered'}), 400
    user = User(
        first_name=data['first_name'],
        last_name=data['last_name'],
        email=data['email'],
        password_hash=hash_password(data['password'])
    )
    db.session.add(user)
    db.session.commit()
    return jsonify({'id': user.id, 'first_name': user.first_name, 'last_name': user.last_name, 'email': user.email}), 201


@app.route('/auth/login', methods=['POST'])
def login():
    data = request.get_json()
    if not data:
        return jsonify({'detail': 'No data provided'}), 400
    user = User.query.filter_by(email=data.get('email')).first()
    if not user or not verify_password(data.get('password', ''), user.password_hash):
        return jsonify({'detail': 'Invalid email or password'}), 401
    token = create_access_token(identity=str(user.id))
    return jsonify({
        'access_token': token,
        'token_type': 'bearer',
        'user': {'id': user.id, 'first_name': user.first_name, 'last_name': user.last_name, 'email': user.email}
    })


@app.route('/auth/logout', methods=['POST'])
def logout():
    return jsonify({'message': 'Logged out successfully'})


# =============================================
#  INVOICE ROUTES
# =============================================
@app.route('/invoices', methods=['GET'])
@jwt_required()
def get_invoices():
    user_id = int(get_jwt_identity())
    status_filter = request.args.get('status')
    query = Invoice.query.filter_by(user_id=user_id)
    if status_filter:
        query = query.filter_by(status=status_filter)
    invoices = query.order_by(Invoice.created_at.desc()).all()
    return jsonify([invoice_to_dict(inv) for inv in invoices])


@app.route('/invoices/<int:invoice_id>', methods=['GET'])
@jwt_required()
def get_invoice(invoice_id):
    user_id = int(get_jwt_identity())
    invoice = Invoice.query.filter_by(id=invoice_id, user_id=user_id).first()
    if not invoice:
        return jsonify({'detail': 'Invoice not found'}), 404
    return jsonify(invoice_to_dict(invoice))


@app.route('/invoices', methods=['POST'])
@jwt_required()
def create_invoice():
    user_id = int(get_jwt_identity())
    data = request.get_json()
    invoice = Invoice(
        invoice_number=generate_invoice_number(),
        user_id=user_id,
        sender_address=data['sender_address'],
        client_name=data['client_name'],
        client_email=data['client_email'],
        client_address=data['client_address'],
        description=data.get('description', ''),
        created_at=datetime.fromisoformat(data['created_at']),
        payment_due=datetime.fromisoformat(data['payment_due']),
        payment_terms=data.get('payment_terms', 30),
        status=data.get('status', 'draft'),
        items=data['items'],
        total=data.get('total', 0)
    )
    db.session.add(invoice)
    db.session.commit()
    return jsonify(invoice_to_dict(invoice)), 201


@app.route('/invoices/<int:invoice_id>', methods=['PUT'])
@jwt_required()
def update_invoice(invoice_id):
    user_id = int(get_jwt_identity())
    invoice = Invoice.query.filter_by(id=invoice_id, user_id=user_id).first()
    if not invoice:
        return jsonify({'detail': 'Invoice not found'}), 404
    data = request.get_json()
    invoice.sender_address = data['sender_address']
    invoice.client_name = data['client_name']
    invoice.client_email = data['client_email']
    invoice.client_address = data['client_address']
    invoice.description = data.get('description', '')
    invoice.created_at = datetime.fromisoformat(data['created_at'])
    invoice.payment_due = datetime.fromisoformat(data['payment_due'])
    invoice.payment_terms = data.get('payment_terms', 30)
    invoice.status = data.get('status', invoice.status)
    invoice.items = data['items']
    invoice.total = data.get('total', 0)
    db.session.commit()
    return jsonify(invoice_to_dict(invoice))


@app.route('/invoices/<int:invoice_id>/status', methods=['PATCH'])
@jwt_required()
def update_status(invoice_id):
    user_id = int(get_jwt_identity())
    invoice = Invoice.query.filter_by(id=invoice_id, user_id=user_id).first()
    if not invoice:
        return jsonify({'detail': 'Invoice not found'}), 404
    data = request.get_json()
    invoice.status = data['status']
    db.session.commit()
    return jsonify(invoice_to_dict(invoice))


@app.route('/invoices/<int:invoice_id>', methods=['DELETE'])
@jwt_required()
def delete_invoice(invoice_id):
    user_id = int(get_jwt_identity())
    invoice = Invoice.query.filter_by(id=invoice_id, user_id=user_id).first()
    if not invoice:
        return jsonify({'detail': 'Invoice not found'}), 404
    db.session.delete(invoice)
    db.session.commit()
    return jsonify({'message': 'Invoice deleted'})


# =============================================
#  ADMIN ROUTES
# =============================================
@app.route('/admin/stats', methods=['GET'])
def admin_stats():
    total_users = User.query.count()
    total_invoices = Invoice.query.count()
    paid = Invoice.query.filter_by(status='paid').count()
    pending = Invoice.query.filter_by(status='pending').count()
    draft = Invoice.query.filter_by(status='draft').count()
    total_revenue = db.session.query(db.func.sum(Invoice.total)).filter_by(status='paid').scalar() or 0
    pending_revenue = db.session.query(db.func.sum(Invoice.total)).filter_by(status='pending').scalar() or 0
    return jsonify({
        'total_users': total_users,
        'total_invoices': total_invoices,
        'paid': paid,
        'pending': pending,
        'draft': draft,
        'total_revenue': total_revenue,
        'pending_revenue': pending_revenue
    })


@app.route('/admin/users', methods=['GET'])
def admin_users():
    users = User.query.all()
    result = []
    for user in users:
        invoice_count = Invoice.query.filter_by(user_id=user.id).count()
        total_revenue = db.session.query(db.func.sum(Invoice.total)).filter_by(
            user_id=user.id, status='paid'
        ).scalar() or 0
        result.append({
            'id': user.id,
            'first_name': user.first_name,
            'last_name': user.last_name,
            'email': user.email,
            'invoice_count': invoice_count,
            'total_revenue': total_revenue,
            'joined': user.created_at.strftime('%d %b %Y') if user.created_at else '—'
        })
    return jsonify(result)


@app.route('/admin/invoices', methods=['GET'])
def admin_invoices():
    invoices = Invoice.query.order_by(Invoice.created_at.desc()).all()
    result = []
    for inv in invoices:
        owner = User.query.get(inv.user_id)
        result.append({
            'id': inv.id,
            'invoice_number': inv.invoice_number,
            'client_name': inv.client_name,
            'client_email': inv.client_email,
            'status': inv.status,
            'total': inv.total,
            'created_at': inv.created_at.strftime('%d %b %Y') if inv.created_at else '—',
            'payment_due': inv.payment_due.strftime('%d %b %Y') if inv.payment_due else '—',
            'owner_name': f"{owner.first_name} {owner.last_name}" if owner else '—',
            'owner_email': owner.email if owner else '—'
        })
    return jsonify(result)


@app.route('/admin/users/<int:user_id>', methods=['DELETE'])
def admin_delete_user(user_id):
    user = User.query.get(user_id)
    if not user:
        return jsonify({'detail': 'User not found'}), 404
    db.session.delete(user)
    db.session.commit()
    return jsonify({'message': 'User deleted'})


@app.route('/admin/invoices/<int:invoice_id>', methods=['DELETE'])
def admin_delete_invoice(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    if not invoice:
        return jsonify({'detail': 'Invoice not found'}), 404
    db.session.delete(invoice)
    db.session.commit()
    return jsonify({'message': 'Invoice deleted'})


@app.route('/admin/invoice-status/<int:invoice_id>', methods=['PATCH'])
def admin_update_status(invoice_id):
    invoice = Invoice.query.get(invoice_id)
    if not invoice:
        return jsonify({'detail': 'Invoice not found'}), 404
    data = request.get_json()
    invoice.status = data['status']
    db.session.commit()
    return jsonify(invoice_to_dict(invoice))


# =============================================
#  RUN APP
# =============================================
if __name__ == '__main__':
    app.run(debug=True, port=8000)