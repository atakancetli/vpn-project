import os
import qrcode
import datetime
import psutil
import io
import platform
import base64
import subprocess
from flask import Flask, render_template, request, redirect, url_for, send_file, flash, jsonify
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization

app = Flask(__name__)

# --- AYARLAR ---
app.config['SECRET_KEY'] = 'cok-gizli-anahtar-degistirin'
CONFIG_DIR = "/vpn-config"
STATIC_DIR = "static"
app.config['SQLALCHEMY_DATABASE_URI'] = f'sqlite:///{CONFIG_DIR}/vpn_database.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# AZURE IP ADRESİN
SERVER_PUBLIC_IP = "20.250.146.8"

SERVER_PRIVATE_KEY_PATH = os.path.join(CONFIG_DIR, "server_private.key")
SERVER_PUBLIC_KEY_PATH = os.path.join(CONFIG_DIR, "server_public.key")

db = SQLAlchemy(app)
login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

if not os.path.exists(STATIC_DIR): os.makedirs(STATIC_DIR)
if not os.path.exists(CONFIG_DIR): os.makedirs(CONFIG_DIR)

# --- MODELLER ---
class Admin(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True)
    password = db.Column(db.String(100))
    def get_id(self): return f"admin_{self.id}"

class VPNUser(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)
    
    # VPN Alanları
    ip_address = db.Column(db.String(20), unique=True, nullable=True)
    public_key = db.Column(db.String(100), nullable=True)
    private_key = db.Column(db.String(100), nullable=True)
    qr_path = db.Column(db.String(100), nullable=True)
    config_content = db.Column(db.Text, nullable=True)
    
    status = db.Column(db.String(20), default='new') 
    created_at = db.Column(db.DateTime, default=datetime.datetime.utcnow)
    
    def get_id(self): return f"user_{self.id}"

class SystemSetting(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(50), unique=True)
    value = db.Column(db.String(200))

@login_manager.user_loader
def load_user(user_id):
    if str(user_id).startswith("admin_"): return Admin.query.get(int(user_id.split("_")[1]))
    elif str(user_id).startswith("user_"): return VPNUser.query.get(int(user_id.split("_")[1]))
    return None

# --- YARDIMCI FONKSİYONLAR ---
def format_bytes(size):
    try:
        size = int(size)
        power = 2**10; n = 0; power_labels = {0 : '', 1: 'KB', 2: 'MB', 3: 'GB', 4: 'TB'}
        while size > power and n < 4: size /= power; n += 1
        return f"{size:.2f} {power_labels[n]}"
    except: return "0 B"

def get_server_keys():
    if os.path.exists(SERVER_PRIVATE_KEY_PATH) and os.path.exists(SERVER_PUBLIC_KEY_PATH):
        with open(SERVER_PRIVATE_KEY_PATH, 'r') as f: priv = f.read().strip()
        with open(SERVER_PUBLIC_KEY_PATH, 'r') as f: pub = f.read().strip()
    else:
        priv, pub = generate_keys_python()
        with open(SERVER_PRIVATE_KEY_PATH, 'w') as f: f.write(priv)
        with open(SERVER_PUBLIC_KEY_PATH, 'w') as f: f.write(pub)
    return priv, pub

def generate_keys_python():
    priv = x25519.X25519PrivateKey.generate()
    pub = priv.public_key()
    return base64.b64encode(priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())).decode('utf-8'), base64.b64encode(pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode('utf-8')

def get_setting(key, default):
    try: s = SystemSetting.query.filter_by(key=key).first(); return s.value if s else default
    except: return default

def set_setting(key, value):
    s = SystemSetting.query.filter_by(key=key).first()
    if s: s.value = value
    else: db.session.add(SystemSetting(key=key, value=value)); db.session.commit()

def manage_wg_peer(public_key, allowed_ips, action='add'):
    try:
        allowed_ips = f"{allowed_ips}/32" if not allowed_ips.endswith("/32") else allowed_ips
        cmd = ["wg", "set", "wg0", "peer", public_key, "remove"] if action == 'remove' else ["wg", "set", "wg0", "peer", public_key, "allowed-ips", allowed_ips]
        subprocess.run(cmd, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE); return True
    except: return False

def get_vpn_stats():
    stats = {}
    try:
        output = subprocess.check_output(["wg", "show", "wg0", "dump"]).decode("utf-8")
        for line in output.strip().split("\n")[1:]:
            parts = line.split("\t")
            if len(parts) > 6: stats[parts[0]] = {'total': int(parts[5]) + int(parts[6])}
    except: pass
    return stats

def restore_wg_peers():
    try:
        subprocess.run("ip link del dev wg0", shell=True, stderr=subprocess.PIPE)
        subprocess.run("ip link add dev wg0 type wireguard", shell=True)
        subprocess.run("ip address add dev wg0 10.13.13.1/24", shell=True)
        subprocess.run(["wg", "set", "wg0", "listen-port", "51820"], check=True)
        subprocess.run(["wg", "set", "wg0", "private-key", SERVER_PRIVATE_KEY_PATH], check=True)
        subprocess.run("ip link set up dev wg0", shell=True)
        
        # İNTERNET ERİŞİM AYARLARI
        subprocess.run("sysctl -w net.ipv4.ip_forward=1", shell=True)
        subprocess.run("iptables -t nat -F", shell=True)
        subprocess.run("iptables -F", shell=True)
        subprocess.run("iptables -P FORWARD ACCEPT", shell=True)
        subprocess.run("iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE", shell=True)
        subprocess.run("iptables -t nat -A POSTROUTING -s 10.13.13.0/24 -j MASQUERADE", shell=True)
        subprocess.run("iptables -A FORWARD -i wg0 -j ACCEPT", shell=True)
        subprocess.run("iptables -A FORWARD -o wg0 -j ACCEPT", shell=True)

        for u in VPNUser.query.filter_by(status='active').all(): 
            manage_wg_peer(u.public_key, u.ip_address, action='add')
            
        print("Sistem ve İnternet Erişimi Hazır.")
    except Exception as e: print(f"Restore Error: {e}")

@app.before_request
def setup_initial():
    db.create_all()
    if not Admin.query.first():
        db.session.add(Admin(username="admin", password=generate_password_hash("admin123", method='scrypt')))
        db.session.commit()
    if not SystemSetting.query.filter_by(key="dns_server").first(): set_setting("dns_server", "1.1.1.1")

with app.app_context(): db.create_all(); restore_wg_peers()

# --- ROTALAR ---

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        admin = Admin.query.filter_by(username=username).first()
        if admin and check_password_hash(admin.password, password):
            login_user(admin); return redirect(url_for('dashboard'))
        user = VPNUser.query.filter_by(username=username).first()
        if user and check_password_hash(user.password, password):
            login_user(user); return redirect(url_for('user_portal'))
        flash('Hatalı giriş!', 'danger')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if VPNUser.query.filter_by(username=username).first() or Admin.query.filter_by(username=username).first():
            flash('Bu kullanıcı adı zaten alınmış.', 'danger')
        else:
            new_user = VPNUser(username=username, password=generate_password_hash(password, method='scrypt'), status='new')
            db.session.add(new_user); db.session.commit()
            flash('Kayıt başarılı! Şimdi giriş yapabilirsiniz.', 'success')
            return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout(): logout_user(); return redirect(url_for('login'))

@app.route('/')
@login_required
def dashboard():
    if isinstance(current_user, VPNUser): return redirect(url_for('user_portal'))
    active_users_db = VPNUser.query.filter_by(status='active').all()
    pending_users_db = VPNUser.query.filter_by(status='pending').all()
    
    wg_stats = get_vpn_stats()
    active_list = []
    total_traffic = 0
    
    for u in active_users_db:
        s = wg_stats.get(u.public_key, {'total': 0})
        active_list.append({'id': u.id, 'username': u.username, 'ip': u.ip_address, 'qr': u.qr_path, 'created_at': u.created_at, 'usage_raw': s['total'], 'usage_fmt': format_bytes(s['total'])})
        total_traffic += s['total']
    
    try: sys_stats = {'cpu': psutil.cpu_percent(), 'ram': psutil.virtual_memory().percent}
    except: sys_stats = {'cpu': 0, 'ram': 0}
    
    return render_template('index.html', active_users=active_list, pending_users=pending_users_db, sys=sys_stats, total_traffic=format_bytes(total_traffic), total_active_count=len(active_users_db))

@app.route('/my_portal')
@login_required
def user_portal():
    if isinstance(current_user, Admin): return redirect(url_for('dashboard'))
    usage = "0 B"
    if current_user.status == 'active':
        usage = format_bytes(get_vpn_stats().get(current_user.public_key, {'total': 0})['total'])
    return render_template('user_portal.html', user=current_user, usage=usage)

@app.route('/request_vpn')
@login_required
def request_vpn():
    if isinstance(current_user, VPNUser) and current_user.status == 'new':
        current_user.status = 'pending'
        db.session.commit()
        flash('VPN talebiniz oluşturuldu. Yönetici onayı bekleniyor.', 'info')
    return redirect(url_for('user_portal'))

@app.route('/add_user', methods=['POST'])
@login_required
def add_user():
    if isinstance(current_user, VPNUser): return "Yetkisiz", 403
    username = request.form.get('username')
    password = request.form.get('password')
    if VPNUser.query.filter_by(username=username).first():
        flash('Bu kullanıcı adı zaten var!', 'danger'); return redirect(url_for('dashboard'))

    priv, pub = generate_keys_python()
    _, server_pub = get_server_keys()
    last = VPNUser.query.filter_by(status='active').order_by(VPNUser.ip_address.desc()).first()
    new_ip = f"10.13.13.{int(last.ip_address.split('.')[-1]) + 1}" if last and last.ip_address else "10.13.13.2"
    
    dns = get_setting("dns_server", "1.1.1.1")
    config = f"[Interface]\nPrivateKey = {priv}\nAddress = {new_ip}/32\nDNS = {dns}\n\n[Peer]\nPublicKey = {server_pub}\nEndpoint = {SERVER_PUBLIC_IP}:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25"
    qr = f"{username}_{new_ip.split('.')[-1]}.png"
    qrcode.make(config).save(os.path.join(STATIC_DIR, qr))
    
    new_user = VPNUser(username=username, password=generate_password_hash(password, method='scrypt'), ip_address=new_ip, public_key=pub, private_key=priv, qr_path=qr, config_content=config, status='active')
    db.session.add(new_user); db.session.commit()
    manage_wg_peer(pub, new_ip, action='add')
    flash(f'{username} oluşturuldu ve aktif edildi.', 'success')
    return redirect(url_for('dashboard'))

@app.route('/approve_user/<int:id>')
@login_required
def approve_user(id):
    if isinstance(current_user, VPNUser): return "Yetkisiz", 403
    user = VPNUser.query.get_or_404(id)
    if user.status == 'active': return redirect(url_for('dashboard'))
    
    priv, pub = generate_keys_python()
    _, server_pub = get_server_keys()
    last = VPNUser.query.filter_by(status='active').order_by(VPNUser.ip_address.desc()).first()
    new_ip = f"10.13.13.{int(last.ip_address.split('.')[-1]) + 1}" if last and last.ip_address else "10.13.13.2"
    
    dns = get_setting("dns_server", "1.1.1.1")
    config = f"[Interface]\nPrivateKey = {priv}\nAddress = {new_ip}/32\nDNS = {dns}\n\n[Peer]\nPublicKey = {server_pub}\nEndpoint = {SERVER_PUBLIC_IP}:51820\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25"
    qr = f"{user.username}_{new_ip.split('.')[-1]}.png"
    qrcode.make(config).save(os.path.join(STATIC_DIR, qr))
    
    user.ip_address = new_ip; user.public_key = pub; user.private_key = priv; user.qr_path = qr; user.config_content = config; user.status = 'active'
    db.session.commit(); manage_wg_peer(pub, new_ip, action='add')
    flash(f'{user.username} onaylandı.', 'success')
    return redirect(url_for('dashboard'))

@app.route('/reject_user/<int:id>')
@login_required
def reject_user(id):
    if isinstance(current_user, VPNUser): return "Yetkisiz", 403
    user = VPNUser.query.get_or_404(id)
    if user.status == 'active':
        manage_wg_peer(user.public_key, user.ip_address, action='remove')
        try: os.remove(os.path.join(STATIC_DIR, user.qr_path))
        except: pass
    db.session.delete(user); db.session.commit()
    return redirect(url_for('dashboard'))

@app.route('/download/<int:id>')
@login_required
def download_config(id):
    if isinstance(current_user, VPNUser) and current_user.id != id: return "Yetkisiz", 403
    u = VPNUser.query.get_or_404(id)
    if u.status != 'active': return "VPN Aktif Değil", 403
    return send_file(io.BytesIO(u.config_content.encode()), mimetype='text/plain', as_attachment=True, download_name=f"{u.username}.conf")

@app.route('/api/stats')
@login_required
def api_stats():
    if isinstance(current_user, VPNUser): return jsonify({})
    active_users = VPNUser.query.filter_by(status='active').all()
    pending_count = VPNUser.query.filter_by(status='pending').count()
    wg_stats = get_vpn_stats()
    total_traffic_raw = 0
    user_data = []
    for u in active_users:
        usage = wg_stats.get(u.public_key, {'total': 0})['total']
        total_traffic_raw += usage
        user_data.append({'id': u.id, 'usage_fmt': format_bytes(usage)})
    try: cpu = psutil.cpu_percent(); ram = psutil.virtual_memory().percent
    except: cpu = 0; ram = 0
    return jsonify({'total_traffic': format_bytes(total_traffic_raw), 'active_count': len(active_users), 'pending_count': pending_count, 'cpu': cpu, 'ram': ram, 'users': user_data})

@app.route('/settings', methods=['GET', 'POST'])
@login_required
def settings():
    if isinstance(current_user, VPNUser): return redirect(url_for('user_portal'))
    if request.method == 'POST': set_setting("dns_server", request.form.get('dns_server')); flash('DNS Güncellendi', 'success')
    return render_template('settings.html', dns_server=get_setting("dns_server", "1.1.1.1"))

@app.route('/server_status')
@login_required
def server_status():
    if isinstance(current_user, VPNUser): return redirect(url_for('user_portal'))
    try:
        uname = platform.uname()
        boot_time = datetime.datetime.fromtimestamp(psutil.boot_time()).strftime("%Y-%m-%d %H:%M:%S")
        cpu_freq = psutil.cpu_freq()
        max_freq = f"{cpu_freq.max:.2f}Mhz" if cpu_freq else "N/A"
        svmem = psutil.virtual_memory()
        disk_usage = psutil.disk_usage('/')
        net_io = psutil.net_io_counters()
        return render_template('server_status.html', os_info=f"{uname.system} {uname.release}", node_name=uname.node, boot_time=boot_time, cpu={'total_cores': psutil.cpu_count(logical=True), 'max_freq': max_freq, 'usage': psutil.cpu_percent(interval=0.1, percpu=True)}, ram={'total': format_bytes(svmem.total), 'percent': svmem.percent, 'used': format_bytes(svmem.used)}, disk={'total': format_bytes(disk_usage.total), 'percent': disk_usage.percent}, net={'sent': format_bytes(net_io.bytes_sent), 'recv': format_bytes(net_io.bytes_recv)})
    except Exception as e: return f"Hata: {str(e)}", 500

@app.route('/api/my_stats')
@login_required
def api_my_stats():
    # Sadece normal kullanıcılar (VPNUser) kullanabilir
    if not isinstance(current_user, VPNUser): return jsonify({})
    
    wg_stats = get_vpn_stats()
    usage = wg_stats.get(current_user.public_key, {'total': 0})['total']
    
    return jsonify({
        'usage_fmt': format_bytes(usage)
    })

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)
