import hashlib
import shutil
from datetime import datetime, timedelta
from functools import wraps

from flask import (Flask, render_template, request, redirect,
                   url_for, flash, session, jsonify)
from flask_sqlalchemy import SQLAlchemy

app = Flask(__name__)
app.config['SECRET_KEY'] = 'restaurante_rbac_secreto_2026'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///restaurante_rbac.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

MAX_INTENTOS = 5
TIEMPO_DESBLOQUEO_MINUTOS = 2

# ══════════════════════════════════════════════════════
# MODELOS
# ══════════════════════════════════════════════════════

class Empleado(db.Model):
    __tablename__ = 'empleados'
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(100), nullable=False)
    cargo = db.Column(db.String(100), nullable=False)
    salario = db.Column(db.Float, nullable=False)
    fecha_contratacion = db.Column(db.DateTime, default=datetime.utcnow)
    activo = db.Column(db.Integer, default=1)
    usuario = db.relationship('Usuario', backref='empleado', uselist=False)

class Cliente(db.Model):
    __tablename__ = 'clientes'
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(100), nullable=False, unique=True)
    telefono = db.Column(db.String(20))
    email = db.Column(db.String(100))
    direccion = db.Column(db.String(200))
    fecha_registro = db.Column(db.DateTime, default=datetime.utcnow)
    pedidos = db.relationship('Pedido', backref='cliente', lazy=True)

class Plato(db.Model):
    __tablename__ = 'platos'
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(100), nullable=False)
    descripcion = db.Column(db.String(200))
    precio = db.Column(db.Float, nullable=False)
    categoria = db.Column(db.String(50))
    disponible = db.Column(db.Integer, default=1)

class Pedido(db.Model):
    __tablename__ = 'pedidos'
    id = db.Column(db.Integer, primary_key=True)
    cliente_id = db.Column(db.Integer, db.ForeignKey('clientes.id'), nullable=False)
    empleado_id = db.Column(db.Integer, db.ForeignKey('empleados.id'), nullable=True)
    fecha = db.Column(db.DateTime, default=datetime.utcnow)
    total = db.Column(db.Float, default=0)
    estado = db.Column(db.String(30), default='completado')
    detalles = db.relationship('DetallePedido', backref='pedido', lazy=True, cascade='all, delete-orphan')

class DetallePedido(db.Model):
    __tablename__ = 'detalle_pedidos'
    id = db.Column(db.Integer, primary_key=True)
    pedido_id = db.Column(db.Integer, db.ForeignKey('pedidos.id'), nullable=False)
    plato_id = db.Column(db.Integer, db.ForeignKey('platos.id'), nullable=False)
    cantidad = db.Column(db.Integer, nullable=False, default=1)
    precio_unitario = db.Column(db.Float, nullable=False)
    plato = db.relationship('Plato')

# ── RBAC ──────────────────────────────────────────────

usuario_rol = db.Table('usuario_rol',
    db.Column('usuario_id', db.Integer, db.ForeignKey('usuarios.id'), primary_key=True),
    db.Column('rol_id', db.Integer, db.ForeignKey('roles.id'), primary_key=True)
)

rol_privilegio = db.Table('rol_privilegio',
    db.Column('rol_id', db.Integer, db.ForeignKey('roles.id'), primary_key=True),
    db.Column('privilegio_id', db.Integer, db.ForeignKey('privilegios.id'), primary_key=True)
)

class Rol(db.Model):
    __tablename__ = 'roles'
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(50), unique=True, nullable=False)
    descripcion = db.Column(db.String(200))
    privilegios = db.relationship('Privilegio', secondary=rol_privilegio, backref='roles')

class Privilegio(db.Model):
    __tablename__ = 'privilegios'
    id = db.Column(db.Integer, primary_key=True)
    nombre = db.Column(db.String(80), unique=True, nullable=False)
    descripcion = db.Column(db.String(200))

class Usuario(db.Model):
    __tablename__ = 'usuarios'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(200), nullable=False)
    empleado_id = db.Column(db.Integer, db.ForeignKey('empleados.id'), nullable=True)
    intentos_fallidos = db.Column(db.Integer, default=0)
    bloqueado = db.Column(db.Integer, default=0)
    fecha_bloqueo = db.Column(db.DateTime, nullable=True)
    roles = db.relationship('Rol', secondary=usuario_rol, backref='usuarios')

    def tiene_privilegio(self, nombre_priv):
        for rol in self.roles:
            for priv in rol.privilegios:
                if priv.nombre == nombre_priv:
                    return True
        return False

    def get_rol_nombre(self):
        return self.roles[0].nombre if self.roles else 'sin_rol'

class Log(db.Model):
    __tablename__ = 'logs'
    id = db.Column(db.Integer, primary_key=True)
    usuario = db.Column(db.String(80))
    accion = db.Column(db.String(200))
    fecha = db.Column(db.DateTime, default=datetime.utcnow)
    detalles = db.Column(db.String(300))

# ══════════════════════════════════════════════════════
# UTILIDADES
# ══════════════════════════════════════════════════════

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def registrar_log(username, accion, detalles=None):
    log = Log(usuario=username, accion=accion, detalles=detalles)
    db.session.add(log)
    db.session.commit()

def usuario_actual():
    uid = session.get('usuario_id')
    if uid:
        return db.session.get(Usuario, uid)
    return None

def desbloquear_cuentas():
    limite = datetime.utcnow() - timedelta(minutes=TIEMPO_DESBLOQUEO_MINUTOS)
    bloqueados = Usuario.query.filter_by(bloqueado=1).filter(
        Usuario.fecha_bloqueo <= limite).all()
    for u in bloqueados:
        u.bloqueado = 0
        u.intentos_fallidos = 0
        u.fecha_bloqueo = None
    if bloqueados:
        db.session.commit()

def login_requerido(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get('usuario_id'):
            flash('Debes iniciar sesion.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def requiere_privilegio(priv):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            u = usuario_actual()
            if not u or not u.tiene_privilegio(priv):
                flash('No tienes permiso para realizar esta accion.', 'error')
                if u:
                    registrar_log(u.username, f'Acceso denegado: {priv}')
                return redirect(url_for('index'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# ══════════════════════════════════════════════════════
# INICIALIZACION
# ══════════════════════════════════════════════════════

def inicializar_sistema():
    db.create_all()
    if Rol.query.first():
        return

    roles_data = [
        ('admin', 'Administrador con todos los permisos'),
        ('empleado', 'Empleado que atiende ventas y clientes'),
        ('visualizador', 'Usuario con permisos de solo lectura'),
    ]
    roles = {}
    for nombre, desc in roles_data:
        r = Rol(nombre=nombre, descripcion=desc)
        db.session.add(r)
        roles[nombre] = r

    privs_data = [
        ('gestionar_empleados', 'Crear, modificar y eliminar empleados'),
        ('ver_empleados', 'Ver lista de empleados'),
        ('gestionar_clientes', 'Crear y modificar clientes'),
        ('eliminar_clientes', 'Eliminar clientes'),
        ('ver_clientes', 'Ver lista de clientes'),
        ('gestionar_platos', 'Crear, modificar y eliminar platos'),
        ('ver_platos', 'Ver menu de platos'),
        ('realizar_ventas', 'Registrar pedidos'),
        ('ver_ventas', 'Ver historial de pedidos'),
        ('ver_logs', 'Ver auditoria del sistema'),
        ('backup', 'Realizar backup de la base de datos'),
        ('gestionar_usuarios', 'Crear y administrar usuarios'),
    ]
    privs = {}
    for nombre, desc in privs_data:
        p = Privilegio(nombre=nombre, descripcion=desc)
        db.session.add(p)
        privs[nombre] = p

    db.session.flush()

    permisos = {
        'admin': list(privs.values()),
        'empleado': [privs[n] for n in ('ver_empleados', 'gestionar_clientes',
                                         'ver_clientes', 'ver_platos',
                                         'realizar_ventas', 'ver_ventas')],
        'visualizador': [privs[n] for n in ('ver_empleados', 'ver_clientes',
                                              'ver_platos', 'ver_ventas')],
    }
    for rol_nombre, lista in permisos.items():
        roles[rol_nombre].privilegios = lista

    db.session.commit()

    empleados_data = [
        ('Juan Perez', 'Chef Principal', 3500000),
        ('Maria Garcia', 'Mesera', 1200000),
        ('Carlos Lopez', 'Cajero', 1500000),
        ('Ana Martinez', 'Ayudante de Cocina', 1100000),
    ]
    empleados = []
    for n, c, s in empleados_data:
        e = Empleado(nombre=n, cargo=c, salario=s)
        db.session.add(e)
        empleados.append(e)

    platos_data = [
        ('Bandeja Paisa', 'Plato tipico colombiano', 25000, 'Principal'),
        ('Ajiaco', 'Sopa tipica bogotana', 18000, 'Sopas'),
        ('Sancocho', 'Sopa de costilla', 20000, 'Sopas'),
        ('Cazuela de Mariscos', 'Mariscos frescos', 35000, 'Mariscos'),
        ('Lomo de Cerdo', 'Con papas y ensalada', 28000, 'Principal'),
        ('Pechuga a la Plancha', 'Con arroz y verduras', 22000, 'Principal'),
        ('Jugo Natural', 'Varios sabores', 5000, 'Bebidas'),
        ('Postre del Dia', 'Consultar disponibilidad', 8000, 'Postres'),
    ]
    for n, d, p, c in platos_data:
        db.session.add(Plato(nombre=n, descripcion=d, precio=p, categoria=c))

    clientes_data = [
        ('Roberto Gomez', '3001234567', 'roberto@email.com', 'Calle 10 #20-30'),
        ('Laura Sanchez', '3009876543', 'laura@email.com', 'Carrera 5 #15-25'),
        ('Diego Torres', '3005551234', None, None),
    ]
    for n, t, e, d in clientes_data:
        db.session.add(Cliente(nombre=n, telefono=t, email=e, direccion=d))

    db.session.flush()

    def _crear(username, password, rol_nombre, emp_id=None):
        if Usuario.query.filter_by(username=username).first():
            return
        rol = roles[rol_nombre]
        u = Usuario(username=username, password=hash_password(password), empleado_id=emp_id)
        u.roles = [rol]
        db.session.add(u)

    _crear('admin', 'Admin#2026', 'admin', empleados[0].id)
    _crear('empleado1', 'Emp#2026', 'empleado', empleados[1].id)
    _crear('viewer1', 'View#2026', 'visualizador', None)
    db.session.commit()

# ══════════════════════════════════════════════════════
# AUTH
# ══════════════════════════════════════════════════════

@app.route('/login', methods=['GET', 'POST'])
def login():
    if session.get('usuario_id'):
        return redirect(url_for('index'))
    desbloquear_cuentas()
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        u = Usuario.query.filter_by(username=username).first()
        if not u:
            flash('Usuario no encontrado.', 'error')
            return render_template('login.html')
        if u.bloqueado:
            secs = (datetime.utcnow() - u.fecha_bloqueo).total_seconds()
            minutos_rest = max(0, TIEMPO_DESBLOQUEO_MINUTOS - int(secs // 60))
            if minutos_rest > 0:
                flash(f'Cuenta bloqueada. Intenta en {minutos_rest} minuto(s).', 'error')
                registrar_log(username, 'Intento acceso cuenta bloqueada')
                return render_template('login.html')
        if u.password == hash_password(password):
            u.intentos_fallidos = 0
            u.bloqueado = 0
            u.fecha_bloqueo = None
            db.session.commit()
            session['usuario_id'] = u.id
            session['username'] = u.username
            session['rol'] = u.get_rol_nombre()
            registrar_log(u.username, 'Login exitoso')
            flash(f'Bienvenido, {u.username}!', 'success')
            return redirect(url_for('index'))
        else:
            u.intentos_fallidos += 1
            if u.intentos_fallidos >= MAX_INTENTOS:
                u.bloqueado = 1
                u.fecha_bloqueo = datetime.utcnow()
                flash(f'Cuenta bloqueada por {TIEMPO_DESBLOQUEO_MINUTOS} minutos.', 'error')
            else:
                flash(f'Contrasena incorrecta. Intentos restantes: {MAX_INTENTOS - u.intentos_fallidos}.', 'error')
            registrar_log(username, f'Login fallido (intento {u.intentos_fallidos}/{MAX_INTENTOS})')
            db.session.commit()
            return render_template('login.html')
    return render_template('login.html')

@app.route('/logout')
def logout():
    if session.get('username'):
        registrar_log(session['username'], 'Cerro sesion')
    session.clear()
    flash('Sesion cerrada correctamente.', 'success')
    return redirect(url_for('login'))

# ══════════════════════════════════════════════════════
# DASHBOARD
# ══════════════════════════════════════════════════════

@app.route('/')
@login_requerido
def index():
    u = usuario_actual()
    stats = {
        'clientes': Cliente.query.count() if u.tiene_privilegio('ver_clientes') else None,
        'platos': Plato.query.filter_by(disponible=1).count() if u.tiene_privilegio('ver_platos') else None,
        'pedidos': Pedido.query.count() if u.tiene_privilegio('ver_ventas') else None,
        'empleados': Empleado.query.filter_by(activo=1).count() if u.tiene_privilegio('ver_empleados') else None,
    }
    pedidos_recientes = []
    if u.tiene_privilegio('ver_ventas'):
        pedidos_recientes = Pedido.query.order_by(Pedido.fecha.desc()).limit(5).all()
    return render_template('index.html', stats=stats, pedidos_recientes=pedidos_recientes)

# ══════════════════════════════════════════════════════
# CLIENTES
# ══════════════════════════════════════════════════════

@app.route('/clientes')
@login_requerido
@requiere_privilegio('ver_clientes')
def clientes():
    lista = Cliente.query.order_by(Cliente.nombre).all()
    registrar_log(session['username'], 'Consulto clientes')
    return render_template('clientes.html', clientes=lista)

@app.route('/clientes/nuevo', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('gestionar_clientes')
def nuevo_cliente():
    if request.method == 'POST':
        nombre = request.form['nombre'].strip()
        telefono = request.form.get('telefono', '').strip()
        email = request.form.get('email', '').strip()
        direccion = request.form.get('direccion', '').strip()
        if not nombre or not telefono:
            flash('Nombre y telefono son obligatorios.', 'error')
            return render_template('nuevo_cliente.html')
        if Cliente.query.filter(db.func.lower(Cliente.nombre) == nombre.lower()).first():
            flash(f'Ya existe un cliente con el nombre "{nombre}".', 'error')
            return render_template('nuevo_cliente.html')
        c = Cliente(nombre=nombre, telefono=telefono or None,
                    email=email or None, direccion=direccion or None)
        db.session.add(c)
        db.session.commit()
        registrar_log(session['username'], f'Creo cliente: {nombre}')
        flash(f'Cliente "{nombre}" registrado.', 'success')
        return redirect(url_for('clientes'))
    return render_template('nuevo_cliente.html')

@app.route('/clientes/eliminar/<int:id>', methods=['POST'])
@login_requerido
@requiere_privilegio('eliminar_clientes')
def eliminar_cliente(id):
    c = Cliente.query.get_or_404(id)
    db.session.delete(c)
    db.session.commit()
    registrar_log(session['username'], f'Elimino cliente: {c.nombre}')
    flash(f'Cliente "{c.nombre}" eliminado.', 'success')
    return redirect(url_for('clientes'))

# ══════════════════════════════════════════════════════
# PLATOS
# ══════════════════════════════════════════════════════

@app.route('/platos')
@login_requerido
@requiere_privilegio('ver_platos')
def platos():
    lista = Plato.query.filter_by(disponible=1).order_by(Plato.categoria, Plato.nombre).all()
    registrar_log(session['username'], 'Consulto menu')
    return render_template('platos.html', platos=lista)

@app.route('/platos/nuevo', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('gestionar_platos')
def nuevo_plato():
    if request.method == 'POST':
        nombre = request.form['nombre'].strip()
        descripcion = request.form.get('descripcion', '').strip()
        categoria = request.form.get('categoria', '').strip()
        try:
            precio = float(request.form['precio'])
        except ValueError:
            flash('El precio debe ser un numero valido.', 'error')
            return render_template('nuevo_plato.html')
        if not nombre:
            flash('El nombre es obligatorio.', 'error')
            return render_template('nuevo_plato.html')
        if precio <= 0:
            flash('El precio debe ser mayor a $0.', 'error')
            return render_template('nuevo_plato.html')
        p = Plato(nombre=nombre, descripcion=descripcion or None,
                  precio=precio, categoria=categoria or None)
        db.session.add(p)
        db.session.commit()
        registrar_log(session['username'], f'Creo plato: {nombre}')
        flash(f'Plato "{nombre}" registrado.', 'success')
        return redirect(url_for('platos'))
    return render_template('nuevo_plato.html')

@app.route('/platos/editar/<int:id>', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('gestionar_platos')
def editar_plato(id):
    p = Plato.query.get_or_404(id)
    if request.method == 'POST':
        try:
            nuevo_precio = float(request.form['precio'])
        except ValueError:
            flash('Precio invalido.', 'error')
            return render_template('editar_plato.html', plato=p)
        if nuevo_precio <= 0:
            flash('El precio debe ser mayor a $0.', 'error')
            return render_template('editar_plato.html', plato=p)
        p.nombre = request.form['nombre'].strip()
        p.descripcion = request.form.get('descripcion', '').strip() or None
        p.categoria = request.form.get('categoria', '').strip() or None
        p.precio = nuevo_precio
        db.session.commit()
        registrar_log(session['username'], f'Edito plato ID {id}: {p.nombre}')
        flash('Plato actualizado.', 'success')
        return redirect(url_for('platos'))
    return render_template('editar_plato.html', plato=p)

@app.route('/platos/eliminar/<int:id>', methods=['POST'])
@login_requerido
@requiere_privilegio('gestionar_platos')
def eliminar_plato(id):
    p = Plato.query.get_or_404(id)
    p.disponible = 0
    db.session.commit()
    registrar_log(session['username'], f'Elimino plato: {p.nombre}')
    flash(f'Plato "{p.nombre}" eliminado del menu.', 'success')
    return redirect(url_for('platos'))

# ══════════════════════════════════════════════════════
# PEDIDOS
# ══════════════════════════════════════════════════════

@app.route('/pedidos')
@login_requerido
@requiere_privilegio('ver_ventas')
def pedidos():
    lista = Pedido.query.order_by(Pedido.fecha.desc()).all()
    registrar_log(session['username'], 'Consulto pedidos')
    return render_template('pedidos.html', pedidos=lista)

@app.route('/pedidos/nuevo', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('realizar_ventas')
def nuevo_pedido():
    u = usuario_actual()
    clientes_lista = Cliente.query.order_by(Cliente.nombre).all()
    platos_lista = Plato.query.filter_by(disponible=1).order_by(Plato.nombre).all()
    if request.method == 'POST':
        cliente_id = request.form.get('cliente_id')
        plato_ids = request.form.getlist('plato_id[]')
        cantidades = request.form.getlist('cantidad[]')
        if not cliente_id:
            flash('Debes seleccionar un cliente.', 'error')
            return render_template('nuevo_pedido.html', clientes=clientes_lista, platos=platos_lista)
        if not plato_ids:
            flash('Debes agregar al menos un plato.', 'error')
            return render_template('nuevo_pedido.html', clientes=clientes_lista, platos=platos_lista)
        pedido = Pedido(cliente_id=int(cliente_id), empleado_id=u.empleado_id)
        db.session.add(pedido)
        db.session.flush()
        total = 0
        for pid, cant in zip(plato_ids, cantidades):
            try:
                cant = int(cant)
                if cant <= 0:
                    continue
            except ValueError:
                continue
            plato = db.session.get(Plato, int(pid))
            if not plato:
                continue
            subtotal = plato.precio * cant
            total += subtotal
            db.session.add(DetallePedido(
                pedido_id=pedido.id, plato_id=plato.id,
                cantidad=cant, precio_unitario=plato.precio))
        pedido.total = total
        db.session.commit()
        registrar_log(session['username'], f'Registro pedido ID {pedido.id} por ${total:,.0f}')
        flash('Pedido registrado con exito.', 'success')
        return redirect(url_for('pedidos'))
    return render_template('nuevo_pedido.html', clientes=clientes_lista, platos=platos_lista)

@app.route('/pedidos/<int:id>')
@login_requerido
@requiere_privilegio('ver_ventas')
def detalle_pedido(id):
    pedido = Pedido.query.get_or_404(id)
    return render_template('detalle_pedido.html', pedido=pedido)

@app.route('/pedidos/eliminar/<int:id>', methods=['POST'])
@login_requerido
@requiere_privilegio('gestionar_clientes')
def eliminar_pedido(id):
    pedido = Pedido.query.get_or_404(id)
    db.session.delete(pedido)
    db.session.commit()
    registrar_log(session['username'], f'Elimino pedido ID {id}')
    flash('Pedido eliminado.', 'success')
    return redirect(url_for('pedidos'))

# ══════════════════════════════════════════════════════
# EMPLEADOS
# ══════════════════════════════════════════════════════

@app.route('/empleados')
@login_requerido
@requiere_privilegio('ver_empleados')
def empleados():
    u = usuario_actual()
    lista = Empleado.query.filter_by(activo=1).order_by(Empleado.nombre).all()
    es_admin = u.tiene_privilegio('gestionar_empleados')
    registrar_log(session['username'], 'Consulto empleados')
    return render_template('empleados.html', empleados=lista, es_admin=es_admin)

@app.route('/empleados/nuevo', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('gestionar_empleados')
def nuevo_empleado():
    if request.method == 'POST':
        nombre = request.form['nombre'].strip()
        cargo = request.form['cargo'].strip()
        try:
            salario = float(request.form['salario'])
        except ValueError:
            flash('Salario invalido.', 'error')
            return render_template('nuevo_empleado.html')
        if not nombre or not cargo:
            flash('Nombre y cargo son obligatorios.', 'error')
            return render_template('nuevo_empleado.html')
        if salario <= 0:
            flash('El salario debe ser mayor a $0.', 'error')
            return render_template('nuevo_empleado.html')
        e = Empleado(nombre=nombre, cargo=cargo, salario=salario)
        db.session.add(e)
        db.session.commit()
        registrar_log(session['username'], f'Creo empleado: {nombre}')
        flash(f'Empleado "{nombre}" registrado.', 'success')
        return redirect(url_for('empleados'))
    return render_template('nuevo_empleado.html')

@app.route('/empleados/editar/<int:id>', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('gestionar_empleados')
def editar_empleado(id):
    e = Empleado.query.get_or_404(id)
    if request.method == 'POST':
        e.nombre = request.form['nombre'].strip()
        e.cargo = request.form['cargo'].strip()
        try:
            e.salario = float(request.form['salario'])
        except ValueError:
            flash('Salario invalido.', 'error')
            return render_template('editar_empleado.html', empleado=e)
        db.session.commit()
        registrar_log(session['username'], f'Edito empleado ID {id}: {e.nombre}')
        flash('Empleado actualizado.', 'success')
        return redirect(url_for('empleados'))
    return render_template('editar_empleado.html', empleado=e)

@app.route('/empleados/eliminar/<int:id>', methods=['POST'])
@login_requerido
@requiere_privilegio('gestionar_empleados')
def eliminar_empleado(id):
    e = Empleado.query.get_or_404(id)
    e.activo = 0
    db.session.commit()
    registrar_log(session['username'], f'Desactivo empleado: {e.nombre}')
    flash(f'Empleado "{e.nombre}" desactivado.', 'success')
    return redirect(url_for('empleados'))

# ══════════════════════════════════════════════════════
# USUARIOS DEL SISTEMA
# ══════════════════════════════════════════════════════

@app.route('/usuarios')
@login_requerido
@requiere_privilegio('gestionar_usuarios')
def usuarios():
    lista = Usuario.query.order_by(Usuario.username).all()
    return render_template('usuarios.html', usuarios=lista)

@app.route('/usuarios/nuevo', methods=['GET', 'POST'])
@login_requerido
@requiere_privilegio('gestionar_usuarios')
def nuevo_usuario():
    roles = Rol.query.all()
    empleados_disponibles = Empleado.query.filter_by(activo=1).all()
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        rol_id = request.form.get('rol_id')
        empleado_id = request.form.get('empleado_id') or None
        if not username or not password or not rol_id:
            flash('Usuario, contrasena y rol son obligatorios.', 'error')
            return render_template('nuevo_usuario.html', roles=roles, empleados=empleados_disponibles)
        if Usuario.query.filter_by(username=username).first():
            flash(f'El usuario "{username}" ya existe.', 'error')
            return render_template('nuevo_usuario.html', roles=roles, empleados=empleados_disponibles)
        rol = Rol.query.get(int(rol_id))
        nuevo = Usuario(username=username, password=hash_password(password),
                        empleado_id=int(empleado_id) if empleado_id else None)
        nuevo.roles = [rol]
        db.session.add(nuevo)
        db.session.commit()
        registrar_log(session['username'], f'Creo usuario {username} con rol {rol.nombre}')
        flash(f'Usuario "{username}" creado con rol {rol.nombre}.', 'success')
        return redirect(url_for('usuarios'))
    return render_template('nuevo_usuario.html', roles=roles, empleados=empleados_disponibles)

@app.route('/usuarios/desbloquear/<int:id>', methods=['POST'])
@login_requerido
@requiere_privilegio('gestionar_usuarios')
def desbloquear_usuario(id):
    u = Usuario.query.get_or_404(id)
    u.bloqueado = 0
    u.intentos_fallidos = 0
    u.fecha_bloqueo = None
    db.session.commit()
    registrar_log(session['username'], f'Desbloqueo usuario: {u.username}')
    flash(f'Usuario "{u.username}" desbloqueado.', 'success')
    return redirect(url_for('usuarios'))

@app.route('/usuarios/eliminar/<int:id>', methods=['POST'])
@login_requerido
@requiere_privilegio('gestionar_usuarios')
def eliminar_usuario(id):
    u = Usuario.query.get_or_404(id)
    if u.id == session.get('usuario_id'):
        flash('No puedes eliminar tu propio usuario.', 'error')
        return redirect(url_for('usuarios'))
    db.session.delete(u)
    db.session.commit()
    registrar_log(session['username'], f'Elimino usuario: {u.username}')
    flash(f'Usuario "{u.username}" eliminado.', 'success')
    return redirect(url_for('usuarios'))

# ══════════════════════════════════════════════════════
# LOGS
# ══════════════════════════════════════════════════════

@app.route('/logs')
@login_requerido
@requiere_privilegio('ver_logs')
def logs():
    lista = Log.query.order_by(Log.fecha.desc()).limit(100).all()
    return render_template('logs.html', logs=lista)

# ══════════════════════════════════════════════════════
# BACKUP
# ══════════════════════════════════════════════════════

@app.route('/backup', methods=['POST'])
@login_requerido
@requiere_privilegio('backup')
def backup():
    fecha = datetime.now().strftime('%Y%m%d_%H%M%S')
    src = 'instance/restaurante_rbac.db'
    dst = f'backup_restaurante_{fecha}.db'
    try:
        shutil.copy(src, dst)
        registrar_log(session['username'], f'Backup creado: {dst}')
        flash(f'Backup creado: {dst}', 'success')
    except Exception as e:
        flash(f'Error al crear backup: {e}', 'error')
    return redirect(url_for('index'))

# ══════════════════════════════════════════════════════
# API
# ══════════════════════════════════════════════════════

@app.route('/api/plato/<int:id>')
@login_requerido
def api_plato(id):
    p = Plato.query.get_or_404(id)
    return jsonify({'id': p.id, 'nombre': p.nombre, 'precio': p.precio})

@app.context_processor
def inject_usuario():
    return dict(usuario_actual=usuario_actual())

if __name__ == '__main__':
    with app.app_context():
        inicializar_sistema()
    app.run(debug=True)
