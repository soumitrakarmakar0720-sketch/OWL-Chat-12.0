import os, re, base64, io, hashlib, secrets
from sqlalchemy import Index
from datetime import datetime, timezone, timedelta
from PIL import Image, ImageOps
from flask import Response
from sqlalchemy.exc import IntegrityError
from flask import Flask, request, session, jsonify, render_template, send_from_directory
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
app=Flask(__name__)
app.config.update(SECRET_KEY=os.environ['SECRET_KEY'],SQLALCHEMY_DATABASE_URI=os.getenv('DATABASE_URL','sqlite:///chat.db').replace('postgres://','postgresql+psycopg://',1).replace('postgresql://','postgresql+psycopg://',1),SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SECURE=os.getenv('RENDER')=='true',SESSION_COOKIE_SAMESITE='Strict',MAX_CONTENT_LENGTH=12000000)
app.config["SESSION_REFRESH_EACH_REQUEST"]=False
app.permanent_session_lifetime=timedelta(days=30)
db=SQLAlchemy(app)
class User(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 name=db.Column(db.String(40),unique=True,nullable=False)
 password=db.Column(db.String(256),nullable=False)
 key=db.Column(db.Text,nullable=False)
class LoginSession(db.Model):
 token=db.Column(db.String(64),primary_key=True)
 uid=db.Column(db.Integer,nullable=False,index=True)
 expires=db.Column(db.Float,nullable=False)

def valid_login_session():
 token=session.get("login_token")
 row=db.session.get(LoginSession,token) if token else None
 return bool(row and row.uid==session.get("uid") and row.expires>datetime.now(timezone.utc).timestamp())

class Identity(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 full_name=db.Column(db.String(100),nullable=False)
 mobile=db.Column(db.String(13),unique=True,nullable=False)
def identity_values(d):
 full=str(d.get('full_name','')).strip(); mobile=str(d.get('mobile','')).strip()
 if mobile.startswith('+91'):mobile=mobile[3:]
 if not full or len(full)>100 or not re.fullmatch(r'[6-9][0-9]{9}',mobile):raise ValueError('Full name and valid Indian mobile number required')
 return full,'+91'+mobile
class Message(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 sender=db.Column(db.Integer,nullable=False)
 recipient=db.Column(db.Integer,nullable=False)
 body=db.Column(db.Text,nullable=False)
Index("ix_message_pair_id", Message.sender, Message.recipient, Message.id)
class MessageMeta(db.Model):
 mid=db.Column(db.Integer,db.ForeignKey("message.id",ondelete="CASCADE"),primary_key=True)
 created=db.Column(db.String(40),nullable=False)
 read=db.Column(db.Boolean,nullable=False,default=False)
 token=db.Column(db.String(36),nullable=True)
class KeyBackup(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 envelope=db.Column(db.Text,nullable=False)
with app.app_context():
 db.create_all()
 for idx in Message.__table__.indexes: idx.create(db.engine, checkfirst=True)
def valid_backup(v):
 return isinstance(v,str) and 20<len(v)<10000
@app.post('/api/key-backup')
def backup():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 if not u:return jsonify(error='Login required'),401
 d=request.get_json()
 if not check_password_hash(u.password,d.get('password','')):return jsonify(error='Invalid password'),403
 if not valid_backup(d.get('backup')):return jsonify(error='Invalid backup'),400
 if db.session.get(KeyBackup,u.id):return jsonify(error='Backup already exists; sign in again'),409
 db.session.add(KeyBackup(uid=u.id,envelope=d['backup']));db.session.commit();return jsonify(ok=True)
@app.get('/')
def home():
 response=send_from_directory(app.template_folder if os.path.isabs(app.template_folder) else os.path.join(app.root_path, app.template_folder), 'index.html');response.headers['Cache-Control']='no-store, no-cache, must-revalidate';response.headers['X-OWL-Version']='17.0-infinity-pro';return response
@app.post('/api/auth')
def auth():
 d=request.get_json(); name=str(d.get('name','')).strip().lower(); pw=d.get('password','')
 if not name or len(name)>40 or len(pw)<10 or len(pw)>200:return jsonify(error='Username required; password must be 10–200 characters'),400
 u=User.query.filter_by(name=name).first()
 if d.get('register'):
  if u:return jsonify(error='Username taken'),409
  try:full,mobile=identity_values(d)
  except ValueError as e:return jsonify(error=str(e)),400
  if d.get('confirm')!=pw:return jsonify(error='Passwords do not match'),400
  if not isinstance(d.get('key'),str) or not d['key']:return jsonify(error='Encryption key required'),400
  try:
   u=User(name=name,password=generate_password_hash(pw),key=d['key']);db.session.add(u);db.session.flush();db.session.add(Identity(uid=u.id,full_name=full,mobile=mobile));db.session.commit()
  except IntegrityError:db.session.rollback();return jsonify(error='Username or mobile already registered'),409
 elif not u or not check_password_hash(u.password,pw):return jsonify(error='Invalid login'),401
 # Admin-created accounts initialize encryption only on first authenticated user device.
 if not u.key:
  if not isinstance(d.get('key'),str) or not d['key']:return jsonify(error='Device initialization required'),400
  changed=User.query.filter_by(id=u.id,key='').update({'key':d['key']});db.session.commit();db.session.refresh(u)
 token=secrets.token_hex(32);db.session.add(LoginSession(token=token,uid=u.id,expires=(datetime.now(timezone.utc)+timedelta(days=30)).timestamp()));db.session.commit();session.clear();session.permanent=True;session['uid']=u.id;session['login_token']=token;b=db.session.get(KeyBackup,u.id);return jsonify(id=u.id,name=u.name,key=u.key,backup=b.envelope if b else None)
@app.route('/api/identity',methods=['GET','POST'])
def identity():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 row=db.session.get(Identity,uid)
 if request.method=='POST':
  d=request.get_json();u=db.session.get(User,uid)
  if not check_password_hash(u.password,d.get('password','')):return jsonify(error='Incorrect password'),403
  try:full,mobile=identity_values(d)
  except ValueError as e:return jsonify(error=str(e)),400
  if not row:row=Identity(uid=uid);db.session.add(row)
  row.full_name=full;row.mobile=mobile
  try:db.session.commit()
  except IntegrityError:db.session.rollback();return jsonify(error='Mobile already registered'),409
 return jsonify(full_name=row.full_name if row else '',mobile=row.mobile if row else '')
@app.post('/api/logout')
def logout():
 token=session.get("login_token")
 if token:LoginSession.query.filter_by(token=token).delete();db.session.commit()
 session.clear();return jsonify(ok=True)
@app.get('/api/users')
def users():
 if not session.get('uid'):return jsonify(error='Login required'),401
 uid=session['uid']
 q=request.args.get('q','').strip().lower()
 if q:
  mobile=re.sub(r'[\s()-]', '', q)
  if mobile.startswith('+91'):mobile=mobile[3:]
  elif len(mobile)==12 and mobile.startswith('91'):mobile=mobile[2:]
  if re.fullmatch(r'[6-9][0-9]{9}',mobile):
   matches=db.session.query(Identity.uid).filter(Identity.mobile=='+91'+mobile)
   rows=User.query.filter(User.id!=uid,db.or_(User.name==q,User.id.in_(matches))).all()
  else:
   rows=User.query.filter(User.id!=uid,User.name==q).all()
 else:
  sent=db.session.query(Message.recipient).filter(Message.sender==uid,~Message.id.in_(db.session.query(Expiry13.mid).filter(Expiry13.expires<=time.time())))
  received=db.session.query(Message.sender).filter(Message.recipient==uid,~Message.id.in_(db.session.query(Expiry13.mid).filter(Expiry13.expires<=time.time())))
  rows=User.query.filter(User.id!=uid,db.or_(User.id.in_(sent),User.id.in_(received))).all()
 expired=db.session.query(Expiry13.mid).filter(Expiry13.expires<=time.time())
 outgoing=db.session.query(Message.recipient.label('peer_id'),Message.id.label('message_id')).filter(Message.sender==uid,~Message.id.in_(expired))
 incoming=db.session.query(Message.sender.label('peer_id'),Message.id.label('message_id')).filter(Message.recipient==uid,~Message.id.in_(expired))
 activity=outgoing.union_all(incoming).subquery()
 latest=dict(db.session.query(activity.c.peer_id,db.func.max(activity.c.message_id)).group_by(activity.c.peer_id).all())
 unread=dict(db.session.query(Message.sender,db.func.count(Message.id)).join(MessageMeta,Message.id==MessageMeta.mid).filter(Message.recipient==uid,MessageMeta.read==False,~Message.id.in_(expired)).group_by(Message.sender).all())
 return jsonify([dict(public_profile(u),last_id=latest.get(u.id,0),unread=unread.get(u.id,0),pref=json.loads(pref.data) if (pref:=db.session.get(ChatPreference,(uid,u.id))) else {}) for u in rows if u.key and not db.session.get(SuspendedUser,u.id) and (q or visible122(uid,u.id,latest.get(u.id,0)))])
@app.route('/api/chat/<int:peer>',methods=['GET','POST'])
def chat(peer):
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if not db.session.get(User,peer) or not db.session.get(User,peer).key:return jsonify(error='Unknown contact'),404
 if request.method=='POST':
  for a,b in ((uid,peer),(peer,uid)):
   pref=db.session.get(ChatPreference,(a,b))
   if pref and json.loads(pref.data).get('blocked'):return jsonify(error='Messaging blocked'),403
  body=request.get_json().get('body');
  if not isinstance(body,str) or len(body)>11000000:return jsonify(error='Invalid message'),400
  token=request.get_json().get('token')
  if token and (not isinstance(token,str) or not re.fullmatch(r'[a-f0-9-]{36}',token)):return jsonify(error='Invalid token'),400
  if token:
   old=Message.query.join(MessageMeta,Message.id==MessageMeta.mid).filter(Message.sender==uid,Message.recipient==peer,MessageMeta.token==token).first()
   if old:return jsonify(ok=True,id=old.id)
  m=Message(sender=uid,recipient=peer,body=body);db.session.add(m);db.session.flush();rule=db.session.get(ExpiryRule13,tuple(sorted((uid,peer))));
  if rule and rule.seconds:db.session.add(Expiry13(mid=m.id,expires=time.time()+rule.seconds))
  db.session.add(MessageMeta(mid=m.id,created=datetime.now(timezone.utc).isoformat(),token=token));db.session.commit();notify(uid,peer);return jsonify(ok=True,id=m.id)
 try:limit=max(20,min(200,int(request.args.get("limit",40))))
 except ValueError:limit=40
 clear=db.session.get(ChatClear122,(uid,peer))
 rows=pair122(uid,peer).filter(Message.id>(clear.cutoff if clear else 0)).order_by(Message.id.desc()).limit(limit).all()
 states={s.mid:json.loads(s.data) for s in MessageState.query.filter_by(uid=uid).filter(MessageState.mid.in_([m.id for m in rows])).all()}
 meta={x.mid:x for x in MessageMeta.query.filter(MessageMeta.mid.in_([m.id for m in rows])).all()}
 if request.args.get('read')=='1' and privacy170(uid).get('receipts',True):
  for m in rows:
   if m.recipient==uid and m.id in meta and not meta[m.id].read:meta[m.id].read=True
  if db.session.dirty:db.session.commit();notify(peer)
 reactions={}
 for r in Reaction.query.filter(Reaction.mid.in_([m.id for m in rows])).all():reactions.setdefault(r.mid,[]).append(dict(uid=r.uid,emoji=r.emoji))
 result=[dict(reactions=reactions.get(m.id,[]),id=m.id,sender=m.sender,body=m.body,pinned=states.get(m.id,{}).get("pin",False),star=states.get(m.id,{}).get("star",False),created=meta[m.id].created if m.id in meta else None,read=meta[m.id].read if m.id in meta else False,token=meta[m.id].token if m.id in meta and m.sender==uid else None) for m in reversed(rows) if not states.get(m.id,{}).get("hide")]
 revision=hashlib.sha256(json.dumps(result,sort_keys=True).encode()).hexdigest()
 if request.args.get("rev")==revision:return jsonify(unchanged=True,revision=revision)
 return jsonify(rows=result,revision=revision,more=len(rows)==limit)

@app.post('/api/account')
def account():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 if not u:return jsonify(error='Login required'),401
 d=request.get_json(); old=d.get('current',''); name=str(d.get('name','')).strip().lower(); pw=d.get('password','')
 if not check_password_hash(u.password,old):return jsonify(error='Incorrect current password'),403
 if not name or len(name)>40 or (pw and not 10<=len(pw)<=200):return jsonify(error='Invalid username or password'),400
 other=User.query.filter_by(name=name).first()
 if other and other.id!=u.id:return jsonify(error='Username taken'),409
 u.name=name
 if pw:
  if not valid_backup(d.get('backup')):return jsonify(error='Encrypted backup required'),400
  b=db.session.get(KeyBackup,u.id)
  if b:b.envelope=d['backup']
  else:db.session.add(KeyBackup(uid=u.id,envelope=d['backup']))
  u.password=generate_password_hash(pw)
 try:db.session.commit()
 except Exception:
  db.session.rollback();return jsonify(error='Account update failed'),409
 return jsonify(name=u.name)

class ChatPreference(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 peer=db.Column(db.Integer,primary_key=True)
 data=db.Column(db.Text,nullable=False,default='{}')
class MessageState(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 mid=db.Column(db.Integer,primary_key=True)
 data=db.Column(db.Text,nullable=False,default='{}')
class Profile(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 about=db.Column(db.String(160),default='')
 display=db.Column(db.String(60),default='')
with app.app_context(): db.create_all()
import json
@app.route('/api/preferences/<int:peer>',methods=['GET','POST'])
def preferences(peer):
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 p=db.session.get(ChatPreference,(uid,peer))
 if request.method=='POST':
  d=request.get_json(); allowed={k:bool(d.get(k)) for k in ('pinned','archived','muted','blocked')}
  if not p:p=ChatPreference(uid=uid,peer=peer);db.session.add(p)
  old=json.loads(p.data or '{}');allowed['nickname']=old.get('nickname','');allowed['theme']=d.get('theme',old.get('theme','aurora'));allowed['theme']=allowed['theme'] if allowed['theme'] in ('emerald','blue','lavender','rose','champagne','aurora','ocean','midnight') else 'aurora';p.data=json.dumps(allowed);db.session.commit()
 return jsonify(json.loads(p.data) if p else {})
@app.post('/api/nickname/<int:peer>')
def nickname(peer):
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if uid==peer or not db.session.get(User,peer):return jsonify(error='Invalid contact'),404
 d=request.get_json(silent=True)
 if not isinstance(d,dict) or not isinstance(d.get('nickname'),str):return jsonify(error='Invalid nickname'),400
 value=d['nickname'].strip()
 if len(value)>60 or any(ord(c)<32 for c in value):return jsonify(error='Use up to 60 characters'),400
 p=db.session.get(ChatPreference,(uid,peer))
 if not p:p=ChatPreference(uid=uid,peer=peer,data='{}');db.session.add(p)
 data=json.loads(p.data);data['nickname']=value;p.data=json.dumps(data);db.session.commit()
 return jsonify(nickname=value)
@app.route('/api/profile',methods=['GET','POST'])
def profile():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 p=db.session.get(Profile,uid)
 if request.method=='POST':
  d=request.get_json()
  if not p:p=Profile(uid=uid);db.session.add(p)
  p.display=str(d.get('display',''))[:60];p.about=str(d.get('about',''))[:160];db.session.commit()
 return jsonify(display=p.display if p else '',about=p.about if p else '')
@app.route('/api/message/<int:mid>',methods=['POST'])
def message_action(mid):
 uid=session.get('uid');m=db.session.get(Message,mid)
 if not uid or not m or uid not in (m.sender,m.recipient) or ( (expiry:=db.session.get(Expiry13,mid)) and expiry.expires<=time.time()):return jsonify(error='Not allowed'),403
 d=request.get_json();action=d.get('action')
 if action=='delete_all':
  if m.sender!=uid:return jsonify(error='Not allowed'),403
  meta=db.session.get(MessageMeta,m.id)
  if meta:db.session.delete(meta);db.session.flush()
  Expiry13.query.filter_by(mid=mid).delete()
  Reaction.query.filter_by(mid=mid).delete();db.session.delete(m)
 elif action=='edit':
  if m.sender!=uid or not isinstance(d.get('body'),str) or len(d['body'])>11000000:return jsonify(error='Not allowed'),403
  m.body=d['body']
 elif action=='react':
  emoji=d.get('emoji','');allowed=('❤️','👍','😂','😮','😢','🔥','')
  if emoji not in allowed:return jsonify(error='Invalid reaction'),400
  r=db.session.get(Reaction,(mid,uid))
  if r and (not emoji or r.emoji==emoji):db.session.delete(r)
  elif r:r.emoji=emoji
  elif emoji:db.session.add(Reaction(mid=mid,uid=uid,emoji=emoji))
 elif action in ('star','hide','pin'):
  s=db.session.get(MessageState,(uid,mid))
  if not s:s=MessageState(uid=uid,mid=mid,data='{}');db.session.add(s)
  v=json.loads(s.data);v[action]=not v.get(action,False);s.data=json.dumps(v)
 else:return jsonify(error='Unknown action'),400
 db.session.commit();notify(m.sender,m.recipient);return jsonify(ok=True)

# Separate administrator portal; no public navigation link.
import hmac, secrets, time
from flask import redirect, abort
class AdminSetting(db.Model):
 name=db.Column(db.String(40),primary_key=True)
 value=db.Column(db.Boolean,nullable=False,default=False)
class SuspendedUser(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
with app.app_context(): db.create_all()
admin_password=os.getenv('ADMIN_PASSWORD','')
admin_hash=generate_password_hash(admin_password) if len(admin_password)>=12 else None
admin_version=hmac.new(app.secret_key.encode(),admin_password.encode(),'sha256').hexdigest()
def setting(name):
 row=db.session.get(AdminSetting,name);return bool(row and row.value)
def admin_ok():
 return bool(admin_hash and session.get('admin_version')==admin_version and session.get('admin_until',0)>time.time())
@app.before_request
def enforce_controls():
 if not request.path.startswith('/api/'):return
 if request.path=='/api/logout':return
 if session.get('uid') and not valid_login_session():
  session.clear()
  if request.path!='/api/auth':return jsonify(error='Login required'),401
 uid=session.get('uid')
 if uid and db.session.get(SuspendedUser,uid):
  session.pop('uid',None);return jsonify(error='Account suspended'),403
 if request.path=='/api/auth' and request.method=='POST':
  d=request.get_json(silent=True) or {}
  if d.get('register') and setting('registration_closed'):return jsonify(error='Registration closed'),403
  u=User.query.filter_by(name=str(d.get('name','')).strip().lower()).first()
  if u and db.session.get(SuspendedUser,u.id):return jsonify(error='Account unavailable'),403
 if setting('maintenance') and request.path!='/api/logout':return jsonify(error='Maintenance in progress'),503
@app.route('/admin',methods=['GET','POST'])
def admin():
 if not admin_hash:return 'Admin unavailable: configure ADMIN_PASSWORD (at least 12 characters).',503
 if 'admin_csrf' not in session:session['admin_csrf']=secrets.token_urlsafe(32)
 error=''
 if request.method=='POST':
  if not hmac.compare_digest(session['admin_csrf'],request.form.get('csrf','')):abort(403)
  action=request.form.get('action')
  if action=='login':
   if request.form.get('username')=='admin' and check_password_hash(admin_hash,request.form.get('password','')):
    session['admin_version']=admin_version;session['admin_until']=time.time()+3600;session['admin_csrf']=secrets.token_urlsafe(32);return redirect('/admin')
   error='Invalid credentials'
  elif not admin_ok():abort(403)
  elif action=='logout':
   for k in ('admin_version','admin_until','admin_csrf'):session.pop(k,None)
   return redirect('/admin')
  elif action in ('registration_closed','maintenance'):
   row=db.session.get(AdminSetting,action)
   if not row:row=AdminSetting(name=action,value=False);db.session.add(row)
   row.value=not row.value;db.session.commit();return redirect('/admin')
  elif action in ('create_user','edit_user'):
   try:
    full,mobile=identity_values(request.form);name=request.form.get('name','').strip().lower();pw=request.form.get('password','')
    if not name or len(name)>40:raise ValueError('Invalid username')
    if action=='create_user':
     if not 10<=len(pw)<=200:raise ValueError('Password must be 10–200 characters')
     u=User(name=name,password=generate_password_hash(pw),key='');db.session.add(u);db.session.flush()
    else:
     u=db.session.get(User,request.form.get('uid',type=int))
     if not u:abort(404)
     u.name=name
    row=db.session.get(Identity,u.id)
    if not row:row=Identity(uid=u.id);db.session.add(row)
    row.full_name=full;row.mobile=mobile;db.session.commit();return redirect('/admin')
   except ValueError as e:db.session.rollback();error=str(e)
   except IntegrityError:db.session.rollback();error='Username or mobile already registered'
  elif action=='reset_password':
   u=db.session.get(User,request.form.get('uid',type=int))
   pw=request.form.get('password','')
   if not u:abort(404)
   if u.key or db.session.get(KeyBackup,u.id):error='This account has encryption keys. The user must change their password in Account & security to preserve encrypted chats.'
   elif not 10<=len(pw)<=200:error='Password must be 10–200 characters.'
   else:
    u.password=generate_password_hash(pw);db.session.commit();return redirect('/admin')
  elif action in ('suspend','reactivate'):
   uid=request.form.get('uid',type=int)
   if not uid or not db.session.get(User,uid):abort(404)
   row=db.session.get(SuspendedUser,uid)
   if action=='suspend' and not row:db.session.add(SuspendedUser(uid=uid))
   if action=='reactivate' and row:db.session.delete(row)
   db.session.commit();return redirect('/admin')
  else:abort(400)
 logged=admin_ok()
 response=app.make_response(render_template('admin.html',logged=logged,error=error,identities={r.uid:r for r in Identity.query.all()} if logged else {},csrf=session['admin_csrf'],users=User.query.with_entities(User.id,User.name).order_by(User.id).all() if logged else [],suspended={r.uid for r in SuspendedUser.query.all()} if logged else set(),messages=Message.query.count() if logged else 0,groups=OwlGroup.query.count() if logged else 0,stories=Story122.query.filter(Story122.expires>time.time()).count() if logged else 0,online=Presence.query.filter(Presence.seen>datetime.now(timezone.utc)-timedelta(seconds=25)).count() if logged else 0,closed=setting('registration_closed') if logged else False,maintenance=setting('maintenance') if logged else False));response.headers['Cache-Control']='no-store';return response

class CallSignal(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 sender=db.Column(db.Integer,nullable=False)
 recipient=db.Column(db.Integer,nullable=False,index=True)
 payload=db.Column(db.Text,nullable=False)
 created=db.Column(db.Float,nullable=False)
with app.app_context():db.create_all()
@app.route('/api/signals',methods=['GET','POST'])
def signals():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if request.method=='POST':
  d=request.get_json(); peer=d.get('peer'); payload=d.get('payload')
  if not isinstance(peer,int) or peer==uid or not db.session.get(User,peer) or db.session.get(SuspendedUser,peer):return jsonify(error='Invalid contact'),400
  for a,b in ((uid,peer),(peer,uid)):
   p=db.session.get(ChatPreference,(a,b))
   if p and json.loads(p.data).get('blocked'):return jsonify(error='Contact blocked'),403
  if not isinstance(payload,str) or len(payload)>100000:return jsonify(error='Invalid signal'),400
  if CallSignal.query.filter_by(sender=uid).filter(CallSignal.created>time.time()-60).count()>150:return jsonify(error='Too many signals'),429
  db.session.add(CallSignal(sender=uid,recipient=peer,payload=payload,created=time.time()));db.session.commit();notify(peer);return jsonify(ok=True)
 CallSignal.query.filter(CallSignal.created<time.time()-90).delete();db.session.commit()
 after=request.args.get('after',0,type=int)
 rows=CallSignal.query.filter_by(recipient=uid).filter(CallSignal.id>after).order_by(CallSignal.id).limit(100).all()
 return jsonify([dict(id=r.id,sender=r.sender,payload=r.payload) for r in rows])
@app.get('/api/call-config')
def call_config():
 if not session.get('uid'):return jsonify(error='Login required'),401
 servers=[{'urls':'stun:stun.l.google.com:19302'}]
 if os.getenv('TURN_URL') and os.getenv('TURN_USERNAME') and os.getenv('TURN_PASSWORD'):servers.append({'urls':os.environ['TURN_URL'],'username':os.environ['TURN_USERNAME'],'credential':os.environ['TURN_PASSWORD']})
 return jsonify(servers=servers)

class Avatar(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 data=db.Column(db.LargeBinary,nullable=False)
 version=db.Column(db.String(40),nullable=False)
with app.app_context(): db.create_all()
def public_profile(u):
 i=db.session.get(Identity,u.id); p=db.session.get(Profile,u.id); a=db.session.get(Avatar,u.id)
 return dict(id=u.id,name=u.name,key=u.key,full_name=(i.full_name if i else (p.display if p and p.display else u.name)),about=p.about if p else '',avatar=f'/api/avatar/{u.id}?v={a.version}' if a else '')
@app.get('/api/me')
def my_profile():
 u=db.session.get(User,session.get('uid')) if session.get('uid') else None
 return jsonify(public_profile(u)) if u else (jsonify(error='Login required'),401)
@app.route('/api/avatar/<int:uid>',methods=['GET','POST','DELETE'])
def avatar(uid):
 current=session.get('uid')
 if not current:return jsonify(error='Login required'),401
 a=db.session.get(Avatar,uid)
 if request.method=='GET':
  if not a or db.session.get(SuspendedUser,uid):return '',404
  return Response(a.data,mimetype='image/jpeg',headers={'Cache-Control':'private, no-store','X-Content-Type-Options':'nosniff'})
 if current!=uid:return jsonify(error='Not allowed'),403
 if request.method=='DELETE':
  if a:db.session.delete(a);db.session.commit()
  return jsonify(ok=True)
 try:
  raw=request.files['photo'].read(5*1024*1024+1)
  if len(raw)>5*1024*1024:raise ValueError()
  with Image.open(io.BytesIO(raw)) as im:
   if im.width*im.height>20000000:raise ValueError()
   im=ImageOps.fit(ImageOps.exif_transpose(im).convert('RGB'),(384,384));out=io.BytesIO();im.save(out,'JPEG',quality=88)
 except Exception:return jsonify(error='Choose a valid image under 5 MB'),400
 import secrets
 if not a:a=Avatar(uid=uid);db.session.add(a)
 a.data=out.getvalue();a.version=secrets.token_hex(12);db.session.commit();return jsonify(ok=True)


class Presence(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 seen=db.Column(db.DateTime(timezone=True),nullable=False)
 typing_to=db.Column(db.Integer,nullable=True)
 typing_until=db.Column(db.DateTime(timezone=True),nullable=True)
with app.app_context(): db.create_all()

@app.post('/api/presence')
def presence():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 d=request.get_json(silent=True) or {}; peer=d.get('peer'); now=datetime.now(timezone.utc)
 if not isinstance(peer,int) or peer==uid:peer=None
 row=db.session.get(Presence,uid)
 if not row:row=Presence(uid=uid,seen=now);db.session.add(row)
 row.seen=now;row.typing_to=peer if d.get('typing') else None;row.typing_until=now+timedelta(seconds=5)
 db.session.commit()
 other=db.session.get(Presence,peer) if peer else None
 def aware(t):return t.replace(tzinfo=timezone.utc) if t and t.tzinfo is None else t
 blocked=any((pref:=db.session.get(ChatPreference,(a,b))) and json.loads(pref.data).get('blocked') for a,b in ((uid,peer),(peer,uid))) if peer else False
 known=peer and Message.query.filter(db.or_(db.and_(Message.sender==uid,Message.recipient==peer),db.and_(Message.sender==peer,Message.recipient==uid))).first()
 if not privacy170(peer).get('online',True) or not other or blocked or not known or db.session.get(SuspendedUser,peer):return jsonify(online=False,typing=False)
 return jsonify(online=aware(other.seen)>now-timedelta(seconds=25),typing=other.typing_to==uid and aware(other.typing_until)>now if other.typing_until else False)

# Realtime invalidation: encrypted payloads continue to use authenticated HTTP.
from flask_sock import Sock
from threading import Lock
from queue import Queue, Empty, Full
sock=Sock(app)
class Reaction(db.Model):
 mid=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,primary_key=True)
 emoji=db.Column(db.String(16),nullable=False)
with app.app_context():db.create_all()
listeners={}
listener_lock=Lock()
def notify(*uids):
 with listener_lock:
  for uid in set(uids):
   for q in listeners.get(uid,()):
    try:q.put_nowait('update')
    except Full:pass
@sock.route('/ws/chat')
def realtime(ws):
 uid=session.get('uid')
 if not uid or not valid_login_session() or not db.session.get(User,uid) or db.session.get(SuspendedUser,uid) or setting('maintenance') or request.headers.get('Origin')!=request.host_url.rstrip('/'):
  ws.close();return
 db.session.remove();q=Queue(maxsize=1)
 with listener_lock:listeners.setdefault(uid,set()).add(q)
 try:
  while ws.connected:
   try:event=q.get(timeout=15)
   except Empty:event='ping'
   if not valid_login_session() or db.session.get(SuspendedUser,uid) or setting('maintenance'):break
   db.session.remove();ws.send(event)
 except Exception:pass
 finally:
  with listener_lock:
   listeners.get(uid,set()).discard(q)
   if not listeners.get(uid):listeners.pop(uid,None)

@app.get('/api/contacts/presence')
def contact_presence():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 sent=db.session.query(Message.recipient.label('peer')).filter(Message.sender==uid)
 received=db.session.query(Message.sender.label('peer')).filter(Message.recipient==uid)
 peers=sent.union(received).subquery()
 rows=Presence.query.filter(Presence.uid.in_(db.session.query(peers.c.peer))).all()
 blocked={p.peer if p.uid==uid else p.uid for p in ChatPreference.query.filter(db.or_(ChatPreference.uid==uid,ChatPreference.peer==uid)).all() if json.loads(p.data).get('blocked')}
 suspended={r.uid for r in SuspendedUser.query.all()}
 now=datetime.now(timezone.utc)
 return jsonify({str(r.uid):r.seen.replace(tzinfo=timezone.utc) > now-timedelta(seconds=25) for r in rows if r.uid not in blocked and r.uid not in suspended and privacy170(r.uid).get('online',True)})

@app.after_request
def no_cache_api(response):
 if request.path.startswith("/api/"):response.headers["Cache-Control"]="no-store"
 if request.path.startswith("/static/") and request.path.endswith((".js",".css")):response.headers["Cache-Control"]="no-cache, must-revalidate"
 response.headers["X-OWL-Version"]="17.0-infinity-pro"
 return response

class InfinityStory(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,index=True,nullable=False)
 recipient=db.Column(db.Integer,index=True,nullable=False)
 body=db.Column(db.Text,nullable=False)
 expires=db.Column(db.Float,nullable=False)
class InfinityCall(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,index=True,nullable=False)
 peer=db.Column(db.Integer,nullable=False)
 kind=db.Column(db.String(12),nullable=False)
 seconds=db.Column(db.Integer,nullable=False)
 created=db.Column(db.Float,nullable=False)
with app.app_context(): db.create_all()
@app.route('/api/infinity/stories',methods=['GET','POST'])
def infinity_stories():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 now=time.time()
 if request.method=='POST':
  d=request.get_json(); p=d.get('peer'); body=d.get('body')
  if not isinstance(p,int) or p==uid or not db.session.get(User,p) or db.session.get(SuspendedUser,p) or not isinstance(body,str) or not 1<=len(body)<=16000:return jsonify(error='Invalid story'),400
  for a,b in ((uid,p),(p,uid)):
   pref=db.session.get(ChatPreference,(a,b))
   if pref and json.loads(pref.data).get('blocked'):return jsonify(error='Contact blocked'),403
  db.session.add(InfinityStory(uid=uid,recipient=p,body=body,expires=now+86400));db.session.commit();notify(p);return jsonify(ok=True)
 rows=InfinityStory.query.filter_by(recipient=uid).filter(InfinityStory.expires>now).order_by(InfinityStory.id.desc()).limit(100).all()
 return jsonify([dict(sender=r.uid,body=r.body,expires=r.expires) for r in rows if not db.session.get(SuspendedUser,r.uid) and not any((pref:=db.session.get(ChatPreference,(a,b))) and json.loads(pref.data).get('blocked') for a,b in ((uid,r.uid),(r.uid,uid)))])
@app.route('/api/infinity/calls',methods=['GET','POST'])
def infinity_calls():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if request.method=='POST':
  d=request.get_json();p=d.get('peer');kind=d.get('kind');seconds=d.get('seconds')
  if not isinstance(p,int) or not db.session.get(User,p) or kind not in ('voice','video') or not isinstance(seconds,int) or not 0<=seconds<=86400:return jsonify(error='Invalid call'),400
  db.session.add(InfinityCall(uid=uid,peer=p,kind=kind,seconds=seconds,created=time.time()));db.session.commit();return jsonify(ok=True)
 return jsonify([dict(peer=r.peer,kind=r.kind,seconds=r.seconds,created=r.created) for r in InfinityCall.query.filter_by(uid=uid).order_by(InfinityCall.id.desc()).limit(100).all()])

# Group envelopes are encrypted separately for each member by the sender.
class OwlGroup(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 title=db.Column(db.String(80),nullable=False)
 owner=db.Column(db.Integer,nullable=False)
class OwlGroupMember(db.Model):
 gid=db.Column(db.Integer,db.ForeignKey('owl_group.id'),primary_key=True)
 uid=db.Column(db.Integer,primary_key=True)
class OwlGroupEnvelope(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 gid=db.Column(db.Integer,index=True,nullable=False)
 sender=db.Column(db.Integer,nullable=False)
 recipient=db.Column(db.Integer,index=True,nullable=False)
 body=db.Column(db.Text,nullable=False)
 created=db.Column(db.Float,nullable=False)
with app.app_context(): db.create_all()
@app.route('/api/groups',methods=['GET','POST'])
def owl_groups():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if request.method=='POST':
  d=request.get_json(silent=True) or {}; title=d.get('title'); ids=d.get('members')
  if not isinstance(title,str) or not 1<=len(title.strip())<=80 or not isinstance(ids,list) or not 1<=len(ids)<=20 or any(type(i)!=int for i in ids):return jsonify(error='Invalid group'),400
  ids=set(ids)|{uid}
  for i in ids:
   u=db.session.get(User,i)
   if not u or not u.key or db.session.get(SuspendedUser,i):return jsonify(error='Member unavailable'),400
   if i!=uid and any((p:=db.session.get(ChatPreference,(a,b))) and json.loads(p.data).get('blocked') for a,b in ((uid,i),(i,uid))):return jsonify(error='Contact blocked'),403
  g=OwlGroup(title=title.strip(),owner=uid);db.session.add(g);db.session.flush()
  for i in ids:db.session.add(OwlGroupMember(gid=g.id,uid=i))
  db.session.commit();return jsonify(id=g.id)
 rows=OwlGroup.query.join(OwlGroupMember,OwlGroup.id==OwlGroupMember.gid).filter(OwlGroupMember.uid==uid).all()
 return jsonify([dict(id=g.id,title=g.title,owner=g.owner) for g in rows])
@app.route('/api/groups/<int:gid>',methods=['GET','POST'])
def owl_group(gid):
 uid=session.get('uid')
 if not uid or not db.session.get(OwlGroupMember,(gid,uid)):return jsonify(error='Not a member'),403
 members=[m.uid for m in OwlGroupMember.query.filter_by(gid=gid).all()]
 if request.method=='POST':
  d=request.get_json(silent=True) or {}; envelopes=d.get('envelopes')
  if not isinstance(envelopes,dict) or set(envelopes)!=set(map(str,members)) or any(not isinstance(v,str) or not 1<=len(v)<=32000 for v in envelopes.values()):return jsonify(error='Invalid envelopes'),400
  for i in members:
   if db.session.get(SuspendedUser,i) or (i!=uid and any((p:=db.session.get(ChatPreference,(a,b))) and json.loads(p.data).get('blocked') for a,b in ((uid,i),(i,uid)))):return jsonify(error='Member unavailable or blocked'),403
  now=time.time()
  for i in members:db.session.add(OwlGroupEnvelope(gid=gid,sender=uid,recipient=i,body=envelopes[str(i)],created=now))
  db.session.commit()
  for i in members:notify(i)
  return jsonify(ok=True)
 rows=OwlGroupEnvelope.query.filter_by(gid=gid,recipient=uid).order_by(OwlGroupEnvelope.id.desc()).limit(100).all()
 return jsonify(members=[public_profile(db.session.get(User,i)) for i in members],messages=[dict(sender=r.sender,body=r.body,created=r.created) for r in reversed(rows)])

# Searchable stories are server-readable, unlike encrypted private messages.
class Story122(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,index=True,nullable=False)
 kind=db.Column(db.String(10),nullable=False)
 caption=db.Column(db.String(1000),nullable=False)
 media=db.Column(db.LargeBinary,nullable=True)
 mime=db.Column(db.String(40),nullable=True)
 expires=db.Column(db.Float,index=True,nullable=False)
class StoryView122(db.Model):
 sid=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,primary_key=True)
class ChatClear122(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 peer=db.Column(db.Integer,primary_key=True)
 cutoff=db.Column(db.Integer,nullable=False,default=0)
 removed=db.Column(db.Integer,nullable=False,default=0)
with app.app_context(): db.create_all()
def pair122(uid,peer):
 return Message.query.filter(db.or_(db.and_(Message.sender==uid,Message.recipient==peer),db.and_(Message.sender==peer,Message.recipient==uid)),~Message.id.in_(db.session.query(Expiry13.mid).filter(Expiry13.expires<=time.time())))
def visible122(uid,peer,last):
 c=db.session.get(ChatClear122,(uid,peer));return not c or last>c.removed
@app.post('/api/chat-management/<int:peer>')
def manage122(peer):
 uid=session.get('uid');d=request.get_json(silent=True) or {};action=d.get('action')
 if not uid:return jsonify(error='Login required'),401
 if peer==uid or not db.session.get(User,peer) or action not in ('clear','remove'):return jsonify(error='Invalid action'),400
 last=pair122(uid,peer).with_entities(db.func.max(Message.id)).scalar() or 0
 c=db.session.get(ChatClear122,(uid,peer))
 if not c:c=ChatClear122(uid=uid,peer=peer,cutoff=0,removed=0);db.session.add(c)
 if action=='clear':c.cutoff=max(c.cutoff,last)
 else:c.removed=max(c.removed,last)
 db.session.commit();return jsonify(ok=True)
def allowed122(uid,owner):
 return story_allowed170(uid,owner) and not db.session.get(SuspendedUser,owner) and not any((p:=db.session.get(ChatPreference,(a,b))) and json.loads(p.data).get('blocked') for a,b in ((uid,owner),(owner,uid)))
@app.route('/api/stories122',methods=['GET','POST'])
def stories122_api():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 now=time.time()
 if request.method=='POST':
  d=request.get_json(silent=True) or {};kind=d.get('kind');caption=d.get('caption','');mime=d.get('mime');media=None
  if kind not in ('text','photo','video') or not isinstance(caption,str) or len(caption)>1000:return jsonify(error='Invalid story'),400
  if kind=='text' and not caption.strip():return jsonify(error='Enter text'),400
  if kind!='text':
   if mime not in (('image/jpeg','image/png','image/webp','image/gif') if kind=='photo' else ('video/mp4','video/webm','video/quicktime')):return jsonify(error='Unsupported media format'),400
   try:media=base64.b64decode(d.get('media',''),validate=True)
   except Exception:return jsonify(error='Invalid media'),400
   if not media or len(media)>5*1024*1024:return jsonify(error='Maximum 5 MB'),400
  db.session.add(Story122(uid=uid,kind=kind,caption=caption,media=media,mime=mime,expires=now+86400));db.session.commit();return jsonify(ok=True)
 q=request.args.get('q','').strip().lower();owners={uid}
 if q:
  mobile=re.sub(r'[\s()-]','',q);mobile=mobile if mobile.startswith('+91') else '+91'+mobile
  owners={u.id for u in User.query.filter(db.or_(User.name==q,User.id.in_(db.session.query(Identity.uid).filter(Identity.mobile==mobile)))).all()}
 else:
  for p,last in db.session.query(Message.recipient,db.func.max(Message.id)).filter(Message.sender==uid).group_by(Message.recipient).all()+db.session.query(Message.sender,db.func.max(Message.id)).filter(Message.recipient==uid).group_by(Message.sender).all():
   if visible122(uid,p,last):owners.add(p)
 rows=Story122.query.filter(Story122.uid.in_(owners),Story122.expires>now).order_by(Story122.id.desc()).limit(100).all()
 viewed={v.sid for v in StoryView122.query.filter(StoryView122.uid==uid,StoryView122.sid.in_([s.id for s in rows])).all()}
 return jsonify([dict(id=s.id,owner=s.uid,name=db.session.get(User,s.uid).name,kind=s.kind,caption=s.caption,expires=s.expires,viewed=s.id in viewed) for s in rows if allowed122(uid,s.uid)])
@app.route('/api/stories122/<int:sid>',methods=['GET','POST'])
def story122_item(sid):
 uid=session.get('uid');s=db.session.get(Story122,sid)
 if not uid:return jsonify(error='Login required'),401
 if not s or s.expires<=time.time() or not allowed122(uid,s.uid):return jsonify(error='Story unavailable'),404
 if request.method=='POST':
  action=(request.get_json(silent=True) or {}).get('action')
  if action=='delete' and uid==s.uid:
   StoryView122.query.filter_by(sid=sid).delete();db.session.delete(s);db.session.commit();return jsonify(ok=True)
  if action=='view' and uid!=s.uid:
   if not db.session.get(StoryView122,(sid,uid)):
    db.session.add(StoryView122(sid=sid,uid=uid))
    try:db.session.commit()
    except IntegrityError:db.session.rollback()
   return jsonify(ok=True)
  return jsonify(error='Not allowed'),403
 if request.args.get('media')=='1':
  if not s.media:return jsonify(error='No media'),404
  return Response(s.media,mimetype=s.mime,headers={'X-Content-Type-Options':'nosniff'})
 return jsonify(viewers=[db.session.get(User,v.uid).name for v in StoryView122.query.filter_by(sid=sid).all() if db.session.get(User,v.uid)] if uid==s.uid else [])


class ExpiryRule13(db.Model):
 a=db.Column(db.Integer,primary_key=True)
 b=db.Column(db.Integer,primary_key=True)
 seconds=db.Column(db.Integer,nullable=False,default=0)
class Expiry13(db.Model):
 mid=db.Column(db.Integer,primary_key=True)
 expires=db.Column(db.Float,index=True,nullable=False)
with app.app_context(): db.create_all()
@app.route('/api/expiry13/<int:peer>',methods=['GET','POST'])
def expiry13(peer):
 uid=session.get('uid')
 if not uid or uid==peer or not db.session.get(User,peer):return jsonify(error='Invalid contact'),403
 a,b=sorted((uid,peer));row=db.session.get(ExpiryRule13,(a,b))
 if request.method=='POST':
  if not allowed122(uid,peer):return jsonify(error='Contact blocked'),403
  seconds=(request.get_json(silent=True) or {}).get('seconds')
  if type(seconds)!=int or seconds not in (0,86400,604800,2592000):return jsonify(error='Invalid duration'),400
  if not row:row=ExpiryRule13(a=a,b=b,seconds=seconds);db.session.add(row)
  else:row.seconds=seconds
  db.session.commit();notify(uid,peer)
 return jsonify(seconds=row.seconds if row else 0)
@app.post('/api/group13/<int:gid>')
def group13(gid):
 uid=session.get('uid');g=db.session.get(OwlGroup,gid)
 if not uid or not g or not db.session.get(OwlGroupMember,(gid,uid)):return jsonify(error='Not a member'),403
 d=request.get_json(silent=True) or {};action=d.get('action')
 if action=='leave':
  if g.owner==uid:return jsonify(error='Owner must delete the group instead'),400
  target=uid
 elif g.owner!=uid:return jsonify(error='Owner only'),403
 elif action=='rename':
  title=d.get('title');
  if not isinstance(title,str) or not 1<=len(title.strip())<=80:return jsonify(error='Invalid name'),400
  g.title=title.strip();db.session.commit();return jsonify(ok=True)
 elif action=='delete':
  OwlGroupEnvelope.query.filter_by(gid=gid).delete();OwlGroupMember.query.filter_by(gid=gid).delete();db.session.delete(g);db.session.commit();return jsonify(ok=True)
 elif action in ('add','remove'):
  target=d.get('uid')
  if type(target)!=int or target==uid:return jsonify(error='Invalid member'),400
  if action=='add':
   u=db.session.get(User,target)
   if not u or not u.key or not allowed122(uid,target):return jsonify(error='Member unavailable'),400
   if not db.session.get(OwlGroupMember,(gid,target)):
    if OwlGroupMember.query.filter_by(gid=gid).count()>=21:return jsonify(error='Group full'),400
    db.session.add(OwlGroupMember(gid=gid,uid=target))
   db.session.commit();return jsonify(ok=True)
 else:return jsonify(error='Invalid action'),400
 member=db.session.get(OwlGroupMember,(gid,target))
 if member:db.session.delete(member)
 OwlGroupEnvelope.query.filter_by(gid=gid,recipient=target).delete();db.session.commit();return jsonify(ok=True)

# Combined social modules; separate tables preserve existing schema.
class Social133(db.Model):
 kind=db.Column(db.String(24),primary_key=True)
 scope=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,primary_key=True)
 data=db.Column(db.Text,nullable=False)
class Item133(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 kind=db.Column(db.String(24),index=True)
 owner=db.Column(db.Integer,index=True)
 scope=db.Column(db.Integer,index=True,default=0)
 data=db.Column(db.Text,nullable=False)
 due=db.Column(db.Float,index=True,default=0)
with app.app_context(): db.create_all()
def get133(kind,scope,uid):
 r=db.session.get(Social133,(kind,scope,uid));return json.loads(r.data) if r else None
def put133(kind,scope,uid,data):
 r=db.session.get(Social133,(kind,scope,uid))
 if not r:r=Social133(kind=kind,scope=scope,uid=uid,data='');db.session.add(r)
 r.data=json.dumps(data)
def member133(g,u):return bool(db.session.get(OwlGroup,g) and db.session.get(OwlGroupMember,(g,u)))
def item133(r):return dict(id=r.id,kind=r.kind,owner=r.owner,scope=r.scope,due=r.due,**json.loads(r.data))
@app.route('/api/social133/<kind>/<int:scope>',methods=['GET','POST'])
def social133(kind,scope):
 u=session.get('uid');d=request.get_json(silent=True) or {};post=request.method=='POST'
 if not u:return jsonify(error='Login required'),401
 if kind=='dp':
  if not member133(scope,u):return jsonify(error='Not a member'),403
  if post:
   if db.session.get(OwlGroup,scope).owner!=u:return jsonify(error='Owner only'),403
   try:
    raw=d.get('image','');out=io.BytesIO()
    if raw:
     im=Image.open(io.BytesIO(base64.b64decode(raw,validate=True)));im.thumbnail((256,256));im.convert('RGB').save(out,'JPEG',quality=82)
    put133(kind,scope,0,base64.b64encode(out.getvalue()).decode());db.session.commit()
   except Exception:return jsonify(error='Invalid image'),400
  return jsonify(image=get133(kind,scope,0) or '')
 if kind in ('profile','folders','wallpaper','notes'):
  if post:
   value=d.get('value');encoded=json.dumps(value)
   if len(encoded)>100000:return jsonify(error='Too large'),400
   put133(kind,scope,u,value);db.session.commit()
  return jsonify(value=get133(kind,scope,u))
 if kind in ('poll','event'):
  if not member133(scope,u):return jsonify(error='Not a member'),403
  if post:
   action=d.get('action','create')
   if action=='create':
    q=str(d.get('question','')).strip();opts=d.get('options')
    if not q or len(q)>300 or not isinstance(opts,list) or not 2<=len(opts)<=10 or any(not isinstance(x,str) or not 1<=len(x)<=100 for x in opts):return jsonify(error='Invalid options'),400
    db.session.add(Item133(kind=kind,owner=u,scope=scope,data=json.dumps(dict(question=q,options=opts,closed=False))))
   else:
    r=db.session.get(Item133,d.get('id'))
    if not r or r.kind!=kind or r.scope!=scope:return jsonify(error='Not found'),404
    v=json.loads(r.data)
    if action=='close' and r.owner==u:v['closed']=True;r.data=json.dumps(v)
    elif action=='vote' and not v['closed'] and type(d.get('choice'))==int and 0<=d['choice']<len(v['options']):put133('vote',r.id,u,d['choice'])
    else:return jsonify(error='Not allowed'),403
   db.session.commit()
  result=[]
  for r in Item133.query.filter_by(kind=kind,scope=scope).order_by(Item133.id.desc()).limit(50):
   v=item133(r);counts=[0]*len(v['options'])
   for vote in Social133.query.filter_by(kind='vote',scope=r.id):
    if member133(scope,vote.uid):counts[json.loads(vote.data)]+=1
   v.update(counts=counts,mine=get133('vote',r.id,u));result.append(v)
  return jsonify(result)
 if kind in ('channel','community'):
  if post:
   title=str(d.get('title','')).strip()
   if not title or len(title)>80:return jsonify(error='Invalid title'),400
   groups=d.get('groups',[])
   if not isinstance(groups,list) or any(type(g)!=int or not member133(g,u) for g in groups):return jsonify(error='Invalid groups'),400
   db.session.add(Item133(kind=kind,owner=u,scope=0,data=json.dumps(dict(title=title,groups=groups))));db.session.commit()
  rows=Item133.query.filter_by(kind=kind).order_by(Item133.id.desc()).limit(100)
  return jsonify([item133(r) for r in rows if kind=='channel' or r.owner==u])
 if kind=='channelpost':
  r=db.session.get(Item133,scope)
  if not r or r.kind!='channel':return jsonify(error='Not found'),404
  if post:
   if d.get('follow') is not None:put133('follow',scope,u,bool(d['follow']))
   elif r.owner==u and 0<len(str(d.get('text','')))<4001:db.session.add(Item133(kind=kind,owner=u,scope=scope,data=json.dumps(dict(text=str(d['text'])))))
   else:return jsonify(error='Owner only'),403
   db.session.commit()
  return jsonify(following=bool(get133('follow',scope,u)),posts=[item133(x) for x in Item133.query.filter_by(kind=kind,scope=scope).order_by(Item133.id.desc()).limit(100)])
 if kind=='schedule':
  if post:
   if d.get('cancel') or d.get('edit'):
    r=Item133.query.filter_by(id=d.get('cancel') or d.get('edit'),kind=kind,owner=u).with_for_update().first()
    if not r:return jsonify(error='Pending message not found'),404
    v=json.loads(r.data)
    if d.get('cancel'):
     v.pop('body',None);v['status']='cancelled';r.kind='schedule_log';r.data=json.dumps(v)
    else:
     due=d.get('due')
     if type(due) not in (int,float) or not time.time()<due<time.time()+366*86400:return jsonify(error='Invalid date'),400
     r.due=due
    db.session.commit()
   else:
    peer=d.get('peer');gid=d.get('gid');due=d.get('due');body=d.get('body');repeat=d.get('repeat','off')
    if repeat not in ('off','daily','weekly','monthly'):return jsonify(error='Invalid repeat'),400
    if type(due) not in (int,float) or not time.time()<due<time.time()+366*86400:return jsonify(error='Invalid date'),400
    if gid:
     if type(gid)!=int or not member133(gid,u) or not isinstance(body,dict) or set(body)!=set(str(m.uid) for m in OwlGroupMember.query.filter_by(gid=gid)) or any(not isinstance(x,str) or len(x)>32000 for x in body.values()):return jsonify(error='Invalid group message'),400
    elif type(peer)!=int or not db.session.get(User,peer) or not allowed122(u,peer) or not isinstance(body,str) or len(body)>32000:return jsonify(error='Invalid message'),400
    db.session.add(Item133(kind=kind,owner=u,scope=gid or peer,due=due,data=json.dumps(dict(body=body,group=bool(gid),repeat=repeat))));db.session.commit()
  result=[]
  for r in Item133.query.filter(Item133.kind.in_(['schedule','schedule_log']),Item133.owner==u).order_by(Item133.due.desc()).limit(200):
   v=json.loads(r.data);target=db.session.get(OwlGroup if v.get('group') else User,r.scope)
   result.append(dict(id=r.id,scope=r.scope,due=r.due,status=v.get('status','pending'),repeat=v.get('repeat','off'),target=(target.title if v.get('group') else target.name) if target else 'Unavailable',group=v.get('group',False)))
  return jsonify(result)
 return jsonify(error='Unknown feature'),404

def deliver157():
 if setting('maintenance'):return 0
 now=time.time();rows=Item133.query.filter_by(kind='schedule').filter(Item133.due<=now).order_by(Item133.due).limit(20).with_for_update(skip_locked=True).all();changed=set()
 for r in rows:
  d=json.loads(r.data);u=r.owner;p=r.scope;ok=False
  if db.session.get(User,u) and not db.session.get(SuspendedUser,u):
   if d['group']:
    members=[m.uid for m in OwlGroupMember.query.filter_by(gid=p)]
    if db.session.get(OwlGroup,p) and u in members and set(d['body'])==set(map(str,members)) and all(allowed122(u,i) for i in members):
     for i in members:db.session.add(OwlGroupEnvelope(gid=p,sender=u,recipient=i,body=d['body'][str(i)],created=now))
     changed.update(members);ok=True
   elif db.session.get(User,p) and allowed122(u,p):
    m=Message(sender=u,recipient=p,body=d['body']);db.session.add(m);db.session.flush();db.session.add(MessageMeta(mid=m.id,created=datetime.now(timezone.utc).isoformat()));rule=db.session.get(ExpiryRule13,tuple(sorted((u,p))))
    if rule and rule.seconds:db.session.add(Expiry13(mid=m.id,expires=now+rule.seconds))
    changed.update((u,p));ok=True
  repeat=d.get('repeat','off');log=dict(group=d['group'],status='sent' if ok else 'failed',repeat=repeat)
  if ok and repeat!='off':
   db.session.add(Item133(kind='schedule_log',owner=u,scope=p,due=r.due,data=json.dumps(log)))
   # Skip missed occurrences instead of flooding recipients after downtime.
   import calendar
   dt=datetime.fromtimestamp(r.due,timezone.utc)
   while dt.timestamp()<=now:
    if repeat=='monthly':
     y=dt.year+(dt.month==12);m=dt.month%12+1;dt=dt.replace(year=y,month=m,day=min(dt.day,calendar.monthrange(y,m)[1]))
    else:dt+=timedelta(days=1 if repeat=='daily' else 7)
   r.due=dt.timestamp()
  else:r.kind='schedule_log';r.data=json.dumps(log)
 if rows:db.session.commit();notify(*changed)
 return len(rows)

@app.before_request
def deliver133():
 if session.get('uid') and request.path.startswith('/api/') and request.path!='/api/logout':deliver157()

@app.post('/internal/scheduler')
def scheduler157():
 token=os.getenv('SCHEDULER_TOKEN','')
 if len(token)<32 or not hmac.compare_digest(request.headers.get('Authorization',''),'Bearer '+token):return jsonify(error='Unauthorized'),401
 return jsonify(processed=deliver157())

# Galaxy: contact-scoped social posts, story reactions and session controls.
class GalaxyPost(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,index=True,nullable=False)
 text=db.Column(db.Text,nullable=False)
 created=db.Column(db.Float,nullable=False)
class GalaxyReaction(db.Model):
 kind=db.Column(db.String(12),primary_key=True)
 target=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,primary_key=True)
class GalaxyComment(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 post=db.Column(db.Integer,index=True,nullable=False)
 uid=db.Column(db.Integer,nullable=False)
 text=db.Column(db.Text,nullable=False)
with app.app_context():db.create_all()
def galaxy_contacts(u):
 return {u}|{p for p,last in db.session.query(Message.recipient,db.func.max(Message.id)).filter(Message.sender==u).group_by(Message.recipient).all()+db.session.query(Message.sender,db.func.max(Message.id)).filter(Message.recipient==u).group_by(Message.sender).all() if visible122(u,p,last) and allowed122(u,p)}
def galaxy_name(u):
 r=db.session.get(User,u);return r.name if r else 'Unavailable'
@app.route('/api/galaxy/<kind>/<int:target>',methods=['GET','POST'])
def galaxy(kind,target):
 u=session.get('uid');d=request.get_json(silent=True) or {}
 if not u:return jsonify(error='Login required'),401
 if kind=='sessions':
  if request.method=='POST':
   LoginSession.query.filter(LoginSession.uid==u,LoginSession.token!=session.get('login_token')).delete();db.session.commit()
  return jsonify(count=LoginSession.query.filter(LoginSession.uid==u,LoginSession.expires>time.time()).count())
 if kind in ('feed','post'):
  return jsonify(error='OWL Feed has been discontinued'),410
 if kind=='story':
  p=db.session.get(Story122,target)
  if not p or not allowed122(u,p.uid) or p.expires<=time.time():return jsonify(error='Unavailable'),404
  if request.method=='POST':
   if d.get('action')!='like':return jsonify(error='Not allowed'),403
   r=db.session.get(GalaxyReaction,(kind,target,u))
   if r:db.session.delete(r)
   else:db.session.add(GalaxyReaction(kind=kind,target=target,uid=u))
   db.session.commit()
  return jsonify(liked=bool(db.session.get(GalaxyReaction,(kind,target,u))),likes=GalaxyReaction.query.filter_by(kind=kind,target=target).count())
 return jsonify(error='Unknown feature'),404

# Galaxy Ultra additions: separate tables preserve existing records.
class UltraBanner(db.Model):
 uid=db.Column(db.Integer,primary_key=True)
 image=db.Column(db.LargeBinary,nullable=False)
class UltraMedia(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 sender=db.Column(db.Integer,index=True)
 recipient=db.Column(db.Integer,index=True)
 mime=db.Column(db.String(40))
 data=db.Column(db.LargeBinary,nullable=True)
class UltraRoom(db.Model):
 gid=db.Column(db.Integer,primary_key=True)
 uid=db.Column(db.Integer,primary_key=True)
 seen=db.Column(db.Float)
class UltraSignal(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 gid=db.Column(db.Integer,index=True)
 sender=db.Column(db.Integer)
 recipient=db.Column(db.Integer,index=True)
 data=db.Column(db.Text)
 created=db.Column(db.Float)
with app.app_context():db.create_all()
@app.route('/api/ultra/banner/<int:uid>',methods=['GET','POST'])
def ultra_banner(uid):
 u=session.get('uid');d=request.get_json(silent=True) or {}
 if not u or not allowed122(u,uid):return jsonify(error='Unavailable'),403
 r=db.session.get(UltraBanner,uid)
 if request.method=='GET':return Response(r.image,mimetype='image/jpeg',headers={'Cache-Control':'no-store'}) if r else ('',404)
 if u!=uid:return jsonify(error='Forbidden'),403
 if d.get('remove'):
  if r:db.session.delete(r)
 else:
  try:
   raw=base64.b64decode(d['image'],validate=True)
   if len(raw)>5000000:raise ValueError()
   im=Image.open(io.BytesIO(raw));im.thumbnail((1400,700));out=io.BytesIO();im.convert('RGB').save(out,'JPEG',quality=82)
  except Exception:return jsonify(error='Invalid image'),400
  if not r:r=UltraBanner(uid=u,image=b'');db.session.add(r)
  r.image=out.getvalue()
 db.session.commit();return jsonify(ok=True)
@app.route('/api/ultra/media/<int:target>',methods=['GET','POST'])
def ultra_media(target):
 u=session.get('uid');d=request.get_json(silent=True) or {}
 if not u:return jsonify(error='Login required'),401
 if request.method=='GET':
  if not allowed122(u,target):return jsonify(error='Unavailable'),403
  rows=UltraMedia.query.filter(db.or_(db.and_(UltraMedia.sender==u,UltraMedia.recipient==target),db.and_(UltraMedia.sender==target,UltraMedia.recipient==u))).order_by(UltraMedia.id.desc()).limit(50).all()
  return jsonify([dict(id=r.id,sender=r.sender,opened=r.data is None,mime=r.mime) for r in rows])
 if d.get('open'):
  r=UltraMedia.query.filter_by(id=target,recipient=u).with_for_update().first()
  if not r or r.data is None or not allowed122(u,r.sender):return jsonify(error='Already opened or unavailable'),404
  data=r.data;mime=r.mime;r.data=None;db.session.commit();return jsonify(media=base64.b64encode(data).decode(),mime=mime)
 if not db.session.get(User,target) or not allowed122(u,target):return jsonify(error='Unavailable'),403
 try:
  mime=d['mime'];raw=base64.b64decode(d['media'],validate=True)
  if mime not in ('image/jpeg','image/png','image/webp','video/mp4','video/webm') or not 0<len(raw)<=5000000:raise ValueError()
 except Exception:return jsonify(error='Invalid media'),400
 db.session.add(UltraMedia(sender=u,recipient=target,mime=mime,data=raw));db.session.commit();return jsonify(ok=True)
@app.post('/api/ultra/room/<int:gid>')
def ultra_room(gid):
 u=session.get('uid');d=request.get_json(silent=True) or {};now=time.time()
 if not u or not member133(gid,u):return jsonify(error='Not a member'),403
 r=db.session.get(UltraRoom,(gid,u));a=d.get('action')
 if a=='leave':
  if r:db.session.delete(r)
  UltraSignal.query.filter_by(gid=gid,sender=u).delete();UltraSignal.query.filter_by(gid=gid,recipient=u).delete();db.session.commit();return jsonify(ok=True)
 if not r:
  if a!='join':return jsonify(error='Join first'),403
  if UltraRoom.query.filter_by(gid=gid).filter(UltraRoom.seen>now-25).count()>=6:return jsonify(error='Room full'),409
  r=UltraRoom(gid=gid,uid=u,seen=now);db.session.add(r)
 r.seen=now
 if a=='signal':
  p=d.get('peer');s=d.get('signal');v=db.session.get(UltraRoom,(gid,p)) if type(p)==int else None
  if not v or not member133(gid,p) or not allowed122(u,p) or not isinstance(s,dict) or len(json.dumps(s))>60000:return jsonify(error='Invalid signal'),400
  db.session.add(UltraSignal(gid=gid,sender=u,recipient=p,data=json.dumps(s),created=now))
 UltraSignal.query.filter(UltraSignal.created<now-60).delete();db.session.flush()
 members=[x.uid for x in UltraRoom.query.filter_by(gid=gid).filter(UltraRoom.seen>now-25) if member133(gid,x.uid) and allowed122(u,x.uid)]
 rows=UltraSignal.query.filter_by(gid=gid,recipient=u).order_by(UltraSignal.id).all();signals=[dict(sender=x.sender,signal=json.loads(x.data)) for x in rows if x.sender in members]
 for x in rows:db.session.delete(x)
 db.session.commit();return jsonify(members=members,signals=signals)
@app.route('/admin/enterprise',methods=['GET','POST'])
def ultra_admin():
 if not admin_ok():abort(403)
 if request.method=='POST':
  if not hmac.compare_digest(session.get('admin_csrf',''),request.form.get('csrf','')):abort(403)
  if request.form.get('action')=='cleanup':
   db.session.add(AdminAudit170(action='Expired stories and sessions cleanup',created=time.time()))
   StoryView122.query.filter(StoryView122.sid.in_(db.session.query(Story122.id).filter(Story122.expires<=time.time()))).delete(synchronize_session=False)
   Story122.query.filter(Story122.expires<=time.time()).delete();LoginSession.query.filter(LoginSession.expires<=time.time()).delete();db.session.commit()
  return redirect('/admin/enterprise')
 return render_template('enterprise151.html',csrf=session['admin_csrf'],audit=AdminAudit170.query.order_by(AdminAudit170.id.desc()).limit(50).all(),stats={'Channels':Item133.query.filter_by(kind='channel').count(),'Scheduled messages':Item133.query.filter_by(kind='schedule').count(),'Story media bytes':db.session.query(db.func.coalesce(db.func.sum(db.func.length(Story122.media)),0)).scalar(),'Users':User.query.count(),'Suspended':SuspendedUser.query.count(),'Groups':OwlGroup.query.count(),'Active stories':Story122.query.filter(Story122.expires>time.time()).count(),'Active sessions':LoginSession.query.filter(LoginSession.expires>time.time()).count(),'Expired stories':Story122.query.filter(Story122.expires<=time.time()).count()})

class AdminAudit170(db.Model):
 id=db.Column(db.Integer,primary_key=True)
 action=db.Column(db.String(160),nullable=False)
 created=db.Column(db.Float,nullable=False)
with app.app_context(): db.create_all()
def privacy170(uid):
 return get133('privacy170',0,uid) or {} if uid else {}
def story_allowed170(uid,owner):
 if uid==owner:return True
 p=privacy170(owner);mode=p.get('stories','search')
 if mode=='close':return uid in p.get('close',[])
 if mode=='contacts':return pair122(owner,uid).first() is not None
 return True
@app.route('/api/privacy170',methods=['GET','POST'])
def privacy_api170():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 if request.method=='POST':
  d=request.get_json(silent=True) or {};mode=d.get('stories','search');close=d.get('close',[])
  if mode not in ('search','contacts','close') or not isinstance(close,list) or len(close)>200 or any(type(x)!=int for x in close):return jsonify(error='Invalid privacy settings'),400
  put133('privacy170',0,uid,dict(online=bool(d.get('online',True)),receipts=bool(d.get('receipts',True)),stories=mode,close=close));db.session.commit()
 return jsonify(privacy170(uid))
@app.get('/api/blocked170')
def blocked170():
 uid=session.get('uid')
 if not uid:return jsonify(error='Login required'),401
 return jsonify([dict(id=p.peer,name=galaxy_name(p.peer)) for p in ChatPreference.query.filter_by(uid=uid) if json.loads(p.data).get('blocked')])
