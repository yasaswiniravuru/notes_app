from flask import Flask, render_template, redirect, url_for, request, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import bleach

# Initialize Flask app
app = Flask(__name__)
app.config['SECRET_KEY'] = 'a9f8s7d6f5g4h3j2k1l0z9x8c7v6b5n'

# Database config (SQLite for now; change to PostgreSQL/MySQL if needed)
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///notes_app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Initialize DB and Login Manager
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'

# Allowed tags for rich text
ALLOWED_TAGS = list(bleach.sanitizer.ALLOWED_TAGS) + [
    'h1','h2','h3','p','br','strong','em','u','ul','ol','li','a','img','div','span'
]
ALLOWED_ATTRS = {
    **bleach.sanitizer.ALLOWED_ATTRIBUTES,
    'a': ['href','title','target'],
    'img': ['src','alt','width','height'],
    'span': ['style'],
    'div': ['style']
}

# ------------------------------
# MODELS
# ------------------------------
class User(UserMixin, db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    notes = db.relationship("Note", backref="user", lazy=True)


class Note(db.Model):
    __tablename__ = "notes"
    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(200))
    content = db.Column(db.Text)
    font_size = db.Column(db.Integer, default=16)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)


# ------------------------------
# USER LOADER
# ------------------------------
@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


# ------------------------------
# ROUTES
# ------------------------------
@app.route('/')
def index():
    if current_user.is_authenticated:
        return redirect(url_for('notes'))
    return redirect(url_for('login'))


# ---------- AUTH ----------
@app.route('/register', methods=['GET','POST'])
def register():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']

        if User.query.filter_by(email=email).first():
            flash('Email already registered', 'danger')
            return redirect(url_for('register'))

        new_user = User(
            email=email,
            password=generate_password_hash(password)
        )
        db.session.add(new_user)
        db.session.commit()

        login_user(new_user)
        return redirect(url_for('notes'))

    return render_template('register.html')


@app.route('/login', methods=['GET','POST'])
def login():
    if request.method == 'POST':
        email = request.form['email'].strip().lower()
        password = request.form['password']

        user = User.query.filter_by(email=email).first()
        if user and check_password_hash(user.password, password):
            login_user(user)
            return redirect(url_for('notes'))

        flash('Invalid credentials', 'danger')
        return redirect(url_for('login'))

    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))


# ---------- NOTES ----------
@app.route('/notes')
@login_required
def notes():
    notes = Note.query.filter_by(user_id=current_user.id).order_by(Note.updated_at.desc()).all()
    return render_template('notes.html', notes=notes)


@app.route('/notes/create', methods=['GET','POST'])
@login_required
def create_note():
    if request.method == 'POST':
        title = request.form.get('title','').strip()
        raw = request.form.get('content','')
        clean = bleach.clean(raw, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)
        font_size = int(request.form.get('font_size', 16))

        new_note = Note(
            title=title,
            content=clean,
            font_size=font_size,
            user_id=current_user.id
        )
        db.session.add(new_note)
        db.session.commit()

        flash('Note created successfully', 'success')
        return redirect(url_for('notes'))

    return render_template('note_form.html', action='Create', note=None)


@app.route('/notes/<int:note_id>/edit', methods=['GET','POST'])
@login_required
def edit_note(note_id):
    note = Note.query.get(note_id)

    if not note or note.user_id != current_user.id:
        flash('Not allowed', 'danger')
        return redirect(url_for('notes'))

    if request.method == 'POST':
        title = request.form.get('title','').strip()
        raw = request.form.get('content','')
        clean = bleach.clean(raw, tags=ALLOWED_TAGS, attributes=ALLOWED_ATTRS, strip=True)
        font_size = int(request.form.get('font_size', 16))

        note.title = title
        note.content = clean
        note.font_size = font_size
        note.updated_at = datetime.utcnow()

        db.session.commit()

        flash('Note updated successfully', 'success')
        return redirect(url_for('notes'))

    return render_template('note_form.html', action='Edit', note=note)


@app.route('/notes/<int:note_id>/delete', methods=['POST'])
@login_required
def delete_note(note_id):
    note = Note.query.get(note_id)

    if not note or note.user_id != current_user.id:
        flash('Not allowed', 'danger')
        return redirect(url_for('notes'))

    db.session.delete(note)
    db.session.commit()
    flash('Note deleted successfully', 'success')
    return redirect(url_for('notes'))


# ------------------------------
# MAIN
# ------------------------------
if __name__ == '__main__':
    with app.app_context():
        db.create_all()  # ensure tables exist
    app.run(debug=True)
