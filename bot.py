#!/usr/bin/env python3
"""Azmal Docker VPS Manager — Discord bot. Docker only; no web console."""
from __future__ import annotations
import asyncio, io, json, logging, os, re, secrets, shlex, sqlite3, subprocess, tempfile, time
from pathlib import Path
from datetime import datetime, timezone

import discord
from discord.ext import commands
from dotenv import load_dotenv
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives import serialization

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / '.env')
TOKEN = os.getenv('DISCORD_TOKEN', '').strip()
OWNER_ID = int(os.getenv('BOT_OWNER_ID', '0') or 0)
PREFIX = os.getenv('COMMAND_PREFIX', '!')
PUBLIC_HOST = os.getenv('PUBLIC_HOST', '').strip()
DATA_DIR = Path(os.getenv('DATA_DIR', str(BASE / 'data'))).resolve()
SSH_DIR = Path(os.getenv('SSH_KEYS_DIR', str(BASE / 'ssh_keys'))).resolve()
DB_PATH = Path(os.getenv('DATABASE_PATH', str(DATA_DIR / 'azmal.db'))).resolve()
SSHX_TTL = int(os.getenv('SSHX_TTL_SECONDS', '1800'))
MAX_VPS_PER_USER = int(os.getenv('MAX_VPS_PER_USER', '5'))
DEFAULT_DAYS = int(os.getenv('DEFAULT_VPS_DAYS', '30'))
PORT_MIN = int(os.getenv('PORT_RANGE_START', '22000'))
PORT_MAX = int(os.getenv('PORT_RANGE_END', '29999'))
IMAGE_TAGS = {'ubuntu2404': 'azmal/ubuntu:24.04', 'debian13': 'azmal/debian:13'}
IMAGE_LABELS = {'ubuntu2404': 'Ubuntu 24.04', 'debian13': 'Debian 13'}
DATA_DIR.mkdir(parents=True, exist_ok=True); SSH_DIR.mkdir(parents=True, exist_ok=True)
logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s: %(message)s')
log = logging.getLogger('azmal-vps')

# ---------------------------- database ---------------------------------
def db():
    c = sqlite3.connect(DB_PATH); c.row_factory = sqlite3.Row
    c.execute('PRAGMA journal_mode=WAL')
    c.executescript('''
    CREATE TABLE IF NOT EXISTS admins(user_id INTEGER PRIMARY KEY, added_by INTEGER NOT NULL, added_at REAL NOT NULL);
    CREATE TABLE IF NOT EXISTS vps(id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, name TEXT UNIQUE NOT NULL,
      os_key TEXT NOT NULL, ram_mb INTEGER NOT NULL, cpu REAL NOT NULL, disk_gb INTEGER NOT NULL,
      ssh_port INTEGER NOT NULL UNIQUE, created_at REAL NOT NULL, expires_at REAL, suspended INTEGER NOT NULL DEFAULT 0,
      public_key TEXT NOT NULL, image_tag TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS snapshots(id INTEGER PRIMARY KEY AUTOINCREMENT, vps_id INTEGER NOT NULL, name TEXT NOT NULL,
      image_tag TEXT NOT NULL, created_at REAL NOT NULL, UNIQUE(vps_id,name));
    CREATE TABLE IF NOT EXISTS ports(id INTEGER PRIMARY KEY AUTOINCREMENT, vps_id INTEGER NOT NULL, host_port INTEGER NOT NULL UNIQUE,
      container_port INTEGER NOT NULL, protocol TEXT NOT NULL DEFAULT 'tcp');
    ''')
    c.commit(); return c

def q(sql, args=(), one=False):
    c=db(); cur=c.execute(sql,args); rows=cur.fetchall(); c.commit(); c.close()
    return (rows[0] if rows else None) if one else rows

def is_owner(uid): return int(uid) == OWNER_ID and OWNER_ID != 0
def is_admin(uid): return is_owner(uid) or q('SELECT 1 FROM admins WHERE user_id=?',(int(uid),),True) is not None

def admin_check():
    async def predicate(ctx):
        if not is_admin(ctx.author.id): raise commands.CheckFailure('Only the bot owner or a bot admin can use this command.')
        return True
    return commands.check(predicate)

# ---------------------------- docker -----------------------------------
def docker(*args, timeout=180, check=True):
    try:
        p=subprocess.run(['docker',*map(str,args)],capture_output=True,text=True,timeout=timeout)
    except FileNotFoundError: raise RuntimeError('Docker CLI is missing. Install Docker Engine first.')
    except subprocess.TimeoutExpired: raise RuntimeError('Docker command timed out.')
    out=(p.stdout or '').strip(); err=(p.stderr or '').strip()
    if check and p.returncode: raise RuntimeError((err or out or f'docker exited {p.returncode}')[-1400:])
    return p.returncode, out or err

def container_name(vid): return f'azmal-vps-{vid}'
def get_vps(vid):
    r=q('SELECT * FROM vps WHERE id=?',(int(vid),),True)
    if not r: raise RuntimeError('VPS not found.')
    return dict(r)
def can_access(v, uid): return is_admin(uid) or int(v['owner_id']) == int(uid)
def require_access(v, uid):
    if not can_access(v,uid): raise RuntimeError('You do not have access to this VPS.')

def state(v):
    rc,out=docker('inspect','-f','{{.State.Status}}',v['name'],check=False)
    return out.lower() if rc == 0 else 'deleted'

def free_port():
    used={r['ssh_port'] for r in q('SELECT ssh_port FROM vps')}
    used.update(r['host_port'] for r in q('SELECT host_port FROM ports'))
    candidates=list(set(range(PORT_MIN,PORT_MAX+1))-used); secrets.SystemRandom().shuffle(candidates)
    for p in candidates[:100]:
        import socket
        s=socket.socket();
        try: s.bind(('0.0.0.0',p)); return p
        except OSError: pass
        finally: s.close()
    raise RuntimeError('No free host port in configured port range.')

def generate_keypair():
    key=ed25519.Ed25519PrivateKey.generate()
    private=key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.OpenSSH,serialization.NoEncryption()).decode()
    public=key.public_key().public_bytes(serialization.Encoding.OpenSSH,serialization.PublicFormat.OpenSSH).decode()+' azmal-vps-key'
    return private,public

def ssh_key_dir(vid):
    p=SSH_DIR/container_name(vid)/'.ssh'; p.mkdir(parents=True,exist_ok=True); os.chmod(p,0o700); return p

def write_authorized_key(vid, public):
    p=ssh_key_dir(vid)/'authorized_keys'; p.write_text(public.strip()+'\n'); os.chmod(p,0o600)

def make_vps(owner, ram_gb, cpu, disk_gb, os_key, public_key=None, days=DEFAULT_DAYS):
    if os_key not in IMAGE_TAGS: raise RuntimeError('Unsupported operating system.')
    if not (1 <= ram_gb <= 128 and 1 <= cpu <= 64 and 1 <= disk_gb <= 2000): raise RuntimeError('Resource values are outside allowed limits.')
    count=q('SELECT COUNT(*) AS n FROM vps WHERE owner_id=?',(owner,),True)['n']
    if count >= MAX_VPS_PER_USER and not is_admin(owner): raise RuntimeError(f'User VPS limit reached ({MAX_VPS_PER_USER}).')
    private=None
    if not public_key: private,public_key=generate_keypair()
    if not re.match(r'^(ssh-ed25519|ssh-rsa|ecdsa-sha2-)\S+\s+\S+',public_key.strip()): raise RuntimeError('Invalid SSH public key.')
    vid=q('SELECT COALESCE(MAX(id),109)+1 AS n FROM vps',one=True)['n']
    name=container_name(vid); port=free_port(); keydir=ssh_key_dir(vid)
    write_authorized_key(vid,public_key)
    image=IMAGE_TAGS[os_key]
    # Require actual disk quota support. Never silently create an unlimited-disk VPS.
    args=['run','-d','--name',name,'--hostname',name,'--label','azmal.managed=true','--label',f'azmal.vps_id={vid}',
          '--restart','unless-stopped','--memory',f'{ram_gb}g','--cpus',str(cpu),'--pids-limit','512',
          '--storage-opt',f'size={disk_gb}G','--cap-add','NET_ADMIN','--device','/dev/net/tun',
          '-p',f'{port}:22','-v',f'{keydir}:/root/.ssh:ro']
    args += [image]
    try:
        docker(*args,timeout=300)
    except Exception as e:
        # A failed docker run must not leave a stale DB record or orphan container.
        docker('rm','-f',name,check=False); raise RuntimeError(f'Could not create VPS: {e}. Check that Docker storage quota is supported (overlay2 with XFS project quotas is commonly required).')
    expires=time.time()+max(1,int(days))*86400 if days else None
    q('INSERT INTO vps(id,owner_id,name,os_key,ram_mb,cpu,disk_gb,ssh_port,created_at,expires_at,suspended,public_key,image_tag) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)',
      (vid,owner,name,os_key,ram_gb*1024,cpu,disk_gb,port,time.time(),expires,0,public_key,image))
    return get_vps(vid),private

def remove_vps(v):
    item=SSHX_PROCS.pop(v['id'],None) if 'SSHX_PROCS' in globals() else None
    if item and item.returncode is None: item.terminate()
    docker('rm','-f',v['name'],check=False)
    # Remove snapshots created for this VPS.
    for s in q('SELECT image_tag FROM snapshots WHERE vps_id=?',(v['id'],)):
        docker('image','rm','-f',s['image_tag'],check=False)
    q('DELETE FROM snapshots WHERE vps_id=?',(v['id'],)); q('DELETE FROM ports WHERE vps_id=?',(v['id'],)); q('DELETE FROM vps WHERE id=?',(v['id'],))
    import shutil; shutil.rmtree(SSH_DIR/v['name'],ignore_errors=True)

def power(v, action):
    if v['suspended'] and action in ('start','restart'): raise RuntimeError('This VPS is suspended. Ask a bot admin to unsuspend it.')
    if action=='start': docker('start',v['name'])
    elif action=='stop': docker('stop',v['name'])
    elif action=='restart': docker('restart',v['name'])
    else: raise RuntimeError('Invalid power action.')

def rotate_key(v):
    private,public=generate_keypair(); write_authorized_key(v['id'],public)
    if state(v)=='running': docker('restart',v['name'])
    q('UPDATE vps SET public_key=? WHERE id=?',(public,v['id']))
    return private

def create_snapshot(v):
    tag=f"azmal/snapshot:{v['id']}-{int(time.time())}"
    label=f"snap-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}"
    docker('commit',v['name'],tag,timeout=600)
    q('INSERT INTO snapshots(vps_id,name,image_tag,created_at) VALUES(?,?,?,?)',(v['id'],label,tag,time.time()))
    return label

def reinstall_vps(v):
    # Recreate from the selected base image and preserve the existing public key/SSH port.
    docker('rm','-f',v['name'],check=False)
    keydir=ssh_key_dir(v['id'])
    args=['run','-d','--name',v['name'],'--hostname',v['name'],'--label','azmal.managed=true','--label',f"azmal.vps_id={v['id']}",
      '--restart','unless-stopped','--memory',f"{v['ram_mb']}m",'--cpus',str(v['cpu']),'--pids-limit','512','--storage-opt',f"size={v['disk_gb']}G",
      '--cap-add','NET_ADMIN','--device','/dev/net/tun','-p',f"{v['ssh_port']}:22",'-v',f'{keydir}:/root/.ssh:ro']
    args += [v['image_tag']]
    docker(*args)

def stats(v):
    rc,out=docker('stats','--no-stream','--format','{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}',v['name'],check=False)
    return out if rc==0 else 'Unavailable'

# ---------------------------- SSHX -------------------------------------
SSHX_PROCS={}; SSHX_LOCK=asyncio.Lock()
async def start_sshx(v):
    if state(v)!='running': raise RuntimeError('Start the VPS before opening SSHX.')
    async with SSHX_LOCK:
        old=SSHX_PROCS.pop(v['id'],None)
        if old and old.returncode is None: old.terminate()
        # Run SSHX inside the Docker VPS. Keep stdin open and read the URL from stdout/stderr.
        cmd=['docker','exec','-it',v['name'],'env','TERM=xterm-256color','bash','-lc','curl -fsS https://sshx.io/get | sh -s run']
        proc=await asyncio.create_subprocess_exec(*cmd,stdout=asyncio.subprocess.PIPE,stderr=asyncio.subprocess.STDOUT)
        SSHX_PROCS[v['id']]=proc
        deadline=time.monotonic()+45; lines=[]; url=None
        while time.monotonic()<deadline:
            try: line=await asyncio.wait_for(proc.stdout.readline(),timeout=3)
            except asyncio.TimeoutError:
                if proc.returncode is not None: break
                continue
            if not line:
                if proc.returncode is not None: break
                continue
            text=line.decode(errors='replace').strip()
            if text: lines.append(text)
            m=re.search(r"https://sshx\.io/[^\s\"'<>]+",text)
            if m: url=m.group(0).rstrip('.,)'); break
        if not url:
            proc.terminate(); SSHX_PROCS.pop(v['id'],None)
            raise RuntimeError('SSHX did not return a session URL. Check VPS outbound HTTPS/DNS and try again. Output: '+('\n'.join(lines)[-700:] or 'No output'))
        async def expire():
            await asyncio.sleep(SSHX_TTL)
            p=SSHX_PROCS.pop(v['id'],None)
            if p and p.returncode is None: p.terminate()
        asyncio.create_task(expire())
        return url

# ---------------------------- Tailscale -------------------------------
def tailscale_connect(v, auth_key):
    if state(v) != 'running': raise RuntimeError('Start the VPS before connecting Tailscale.')
    auth_key = auth_key.strip()
    if not auth_key or len(auth_key) > 512 or any(ch.isspace() for ch in auth_key):
        raise RuntimeError('Enter a valid Tailscale auth key.')
    # Start the per-VPS daemon, then authenticate using the key supplied by this VPS owner.
    # The key is not written to the bot .env or database.
    docker('exec', v['name'], 'mkdir', '-p', '/var/lib/tailscale', '/run/tailscale')
    docker('exec', '-d', v['name'], 'tailscaled', '--state=/var/lib/tailscale/tailscaled.state', '--socket=/run/tailscale/tailscaled.sock')
    last_error = ''
    for _ in range(20):
        rc, out = docker('exec', v['name'], 'tailscale', '--socket=/run/tailscale/tailscaled.sock', 'status', check=False)
        if rc == 0: break
        last_error = out
        time.sleep(1)
    else:
        raise RuntimeError('Tailscale daemon did not start: ' + (last_error or 'no status available'))
    rc, out = docker('exec', v['name'], 'tailscale', '--socket=/run/tailscale/tailscaled.sock', 'up', '--authkey=' + auth_key, '--hostname=' + v['name'], '--ssh=false', '--accept-dns=true', check=False, timeout=90)
    if rc != 0:
        raise RuntimeError('Tailscale authentication failed: ' + out[-900:])
    return tailscale_status(v)

def tailscale_status(v):
    if state(v) != 'running': raise RuntimeError('Start the VPS before checking Tailscale.')
    rc, out = docker('exec', v['name'], 'tailscale', '--socket=/run/tailscale/tailscaled.sock', 'ip', '-4', check=False)
    if rc != 0 or not out:
        raise RuntimeError('Tailscale is not connected yet. Use the Connect Tailscale button and enter your own auth key.')
    return out.splitlines()[0].strip()

# ---------------------------- discord UI -------------------------------
intents=discord.Intents.default(); intents.message_content=True; intents.members=True
bot=commands.Bot(command_prefix=PREFIX,intents=intents,help_command=None)

def embed(title,desc='',color=0x252525): return discord.Embed(title=title,description=desc,color=color,timestamp=datetime.now(timezone.utc))
def vps_embed(v):
    host=PUBLIC_HOST or 'YOUR_PUBLIC_HOST'
    ex=f"<t:{int(v['expires_at'])}:R>" if v['expires_at'] else 'Never'
    e=embed(f"Azmal VPS #{v['id']}",f"**OS:** {IMAGE_LABELS[v['os_key']]}\n**State:** `{state(v)}`\n**RAM:** {v['ram_mb']//1024} GB  **CPU:** {v['cpu']} core  **Disk:** {v['disk_gb']} GB\n**SSH:** `ssh -i <private-key> root@{host} -p {v['ssh_port']}`\n**Expires:** {ex}\n**Suspended:** {'Yes' if v['suspended'] else 'No'}")
    e.add_field(name='Usage',value=stats(v),inline=False); return e

class OSSelect(discord.ui.Select):
    def __init__(self,ram,cpu,disk,target):
        self.ram,self.cpu,self.disk,self.target=ram,cpu,disk,target
        super().__init__(placeholder='Choose operating system',min_values=1,max_values=1,options=[discord.SelectOption(label='Ubuntu 24.04',value='ubuntu2404'),discord.SelectOption(label='Debian 13',value='debian13')])
    async def callback(self,interaction):
        await interaction.response.defer(ephemeral=True,thinking=True)
        try:
            v,private=await asyncio.to_thread(make_vps,self.target,self.ram,self.cpu,self.disk,self.values[0])
            await interaction.followup.send(embed=vps_embed(v),ephemeral=True)
            if private:
                try: await self.target.send(f"Your Azmal VPS #{v['id']} SSH private key. Save it securely; the bot does not store this private key.\n```\n{private}\n```\nConnect: `ssh -i <saved-key> root@{PUBLIC_HOST or 'YOUR_PUBLIC_HOST'} -p {v['ssh_port']}`")
                except discord.Forbidden: await interaction.followup.send('DMs are closed. Save this private key now; it will not be stored by the bot:\n```\n'+private+'\n```',ephemeral=True)
        except Exception as e: await interaction.followup.send(f'Create failed: {e}',ephemeral=True)
class OSView(discord.ui.View):
    def __init__(self,*args): super().__init__(timeout=120); self.add_item(OSSelect(*args))

class ConfirmDelete(discord.ui.View):
    def __init__(self,v): super().__init__(timeout=45); self.v=v
    @discord.ui.button(label='Confirm delete VPS',style=discord.ButtonStyle.danger)
    async def confirm(self,interaction,button):
        if not is_admin(interaction.user.id): return await interaction.response.send_message('Bot admin only.',ephemeral=True)
        await interaction.response.defer(ephemeral=True)
        try: await asyncio.to_thread(remove_vps,self.v); await interaction.followup.send('VPS and its snapshots deleted.',ephemeral=True)
        except Exception as e: await interaction.followup.send(f'Delete failed: {e}',ephemeral=True)
        self.stop()
    @discord.ui.button(label='Cancel',style=discord.ButtonStyle.secondary)
    async def cancel(self,interaction,button): await interaction.response.send_message('Cancelled.',ephemeral=True); self.stop()

class TailscaleKeyModal(discord.ui.Modal, title='Connect your Tailscale account'):
    auth_key = discord.ui.TextInput(label='Your Tailscale auth key', placeholder='tskey-auth-…', required=True, max_length=512, style=discord.TextStyle.short)
    def __init__(self, vid):
        super().__init__()
        self.vid = vid
    async def on_submit(self, interaction):
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            v = get_vps(self.vid)
            require_access(v, interaction.user.id)
            ip = await asyncio.to_thread(tailscale_connect, v, str(self.auth_key.value))
            await interaction.followup.send(f'**Tailscale connected.**\nPrivate IP: `{ip}`\nSSH: `ssh -i your-private-key root@{ip}`\n\nYour auth key was used for this connection and is not saved by the bot.', ephemeral=True)
        except Exception as e:
            await interaction.followup.send(f'Tailscale connection failed: {e}', ephemeral=True)

class ManageView(discord.ui.View):
    def __init__(self,vid): super().__init__(timeout=600); self.vid=vid
    async def get(self,interaction):
        try:
            v=get_vps(self.vid); require_access(v,interaction.user.id); return v
        except Exception as e: await interaction.response.send_message(str(e),ephemeral=True); return None
    async def refresh(self,interaction):
        v=await self.get(interaction)
        if v: await interaction.response.edit_message(embed=vps_embed(v),view=self)
    @discord.ui.button(label='Start',style=discord.ButtonStyle.success,row=0)
    async def start(self,i,b):
        v=await self.get(i)
        if v:
            try: await asyncio.to_thread(power,v,'start'); await i.response.edit_message(embed=vps_embed(v),view=self)
            except Exception as e: await i.response.send_message(str(e),ephemeral=True)
    @discord.ui.button(label='Stop',style=discord.ButtonStyle.secondary,row=0)
    async def stopv(self,i,b):
        v=await self.get(i)
        if v:
            try: await asyncio.to_thread(power,v,'stop'); await i.response.edit_message(embed=vps_embed(v),view=self)
            except Exception as e: await i.response.send_message(str(e),ephemeral=True)
    @discord.ui.button(label='Restart',style=discord.ButtonStyle.secondary,row=0)
    async def restart(self,i,b):
        v=await self.get(i)
        if v:
            try: await asyncio.to_thread(power,v,'restart'); await i.response.edit_message(embed=vps_embed(v),view=self)
            except Exception as e: await i.response.send_message(str(e),ephemeral=True)
    @discord.ui.button(label='Refresh',style=discord.ButtonStyle.secondary,row=0)
    async def refresh_btn(self,i,b): await self.refresh(i)
    @discord.ui.button(label='SSH key reset',style=discord.ButtonStyle.secondary,row=1)
    async def reset_key(self,i,b):
        v=await self.get(i)
        if v:
            try:
                private=await asyncio.to_thread(rotate_key,v)
                await i.response.send_message('New private key (save it securely):\n```\n'+private+'\n```',ephemeral=True)
            except Exception as e: await i.response.send_message(str(e),ephemeral=True)
    @discord.ui.button(label='SSHX',style=discord.ButtonStyle.secondary,row=1)
    async def sshx(self,i,b):
        v=await self.get(i)
        if v:
            await i.response.defer(ephemeral=True,thinking=True)
            try: url=await start_sshx(v); await i.followup.send(f'SSHX session (expires in {SSHX_TTL//60} minutes): {url}',ephemeral=True)
            except Exception as e: await i.followup.send(f'SSHX failed: {e}',ephemeral=True)
    @discord.ui.button(label='Connect Tailscale',style=discord.ButtonStyle.primary,row=2)
    async def tailscale_connect_btn(self,i,b):
        v=await self.get(i)
        if v: await i.response.send_modal(TailscaleKeyModal(v['id']))
    @discord.ui.button(label='Tailscale IP',style=discord.ButtonStyle.primary,row=3)
    async def tailscale_ip(self,i,b):
        v=await self.get(i)
        if v:
            try:
                ip=await asyncio.to_thread(tailscale_status,v)
                await i.response.send_message(f'**Tailscale connected**\nPrivate IP: `{ip}`\nSSH: `ssh -i your-private-key root@{ip}`',ephemeral=True)
            except Exception as e: await i.response.send_message(str(e),ephemeral=True)
    @discord.ui.button(label='Snapshot',style=discord.ButtonStyle.secondary,row=1)
    async def snapshot(self,i,b):
        v=await self.get(i)
        if v:
            await i.response.defer(ephemeral=True,thinking=True)
            try:
                name=await asyncio.to_thread(create_snapshot,v); await i.followup.send(f'Snapshot created: `{name}`',ephemeral=True)
            except Exception as e: await i.followup.send(f'Snapshot failed: {e}',ephemeral=True)
    @discord.ui.button(label='Reinstall',style=discord.ButtonStyle.secondary,row=1)
    async def reinstall(self,i,b):
        v=await self.get(i)
        if v:
            if not is_admin(i.user.id): return await i.response.send_message('Bot admin only.',ephemeral=True)
            await i.response.defer(ephemeral=True,thinking=True)
            try: await asyncio.to_thread(reinstall_vps,v); await i.followup.send('VPS reinstalled from its base image. Existing SSH key and port retained.',ephemeral=True)
            except Exception as e: await i.followup.send(f'Reinstall failed: {e}',ephemeral=True)
    @discord.ui.button(label='Delete',style=discord.ButtonStyle.danger,row=2)
    async def delete(self,i,b):
        v=await self.get(i)
        if v:
            if not is_admin(i.user.id): return await i.response.send_message('Bot admin only.',ephemeral=True)
            await i.response.send_message(f'Delete **{v["name"]}** and its snapshots?',view=ConfirmDelete(v),ephemeral=True)
    @discord.ui.button(label='Suspend / Unsuspend',style=discord.ButtonStyle.secondary,row=2)
    async def suspend(self,i,b):
        v=await self.get(i)
        if v:
            if not is_admin(i.user.id): return await i.response.send_message('Bot admin only.',ephemeral=True)
            new=0 if v['suspended'] else 1
            if new: docker('stop',v['name'],check=False)
            q('UPDATE vps SET suspended=? WHERE id=?',(new,v['id']))
            v=get_vps(v['id']); await i.response.edit_message(embed=vps_embed(v),view=self)

class VPSSelect(discord.ui.Select):
    def __init__(self,uid):
        self.uid=uid
        rows=q('SELECT * FROM vps ORDER BY id DESC') if is_admin(uid) else q('SELECT * FROM vps WHERE owner_id=? ORDER BY id DESC',(uid,))
        opts=[discord.SelectOption(label=f"#{r['id']} {r['name']}",description=f"{IMAGE_LABELS.get(r['os_key'],r['os_key'])} · {r['ram_mb']//1024} GB RAM",value=str(r['id'])) for r in rows[:25]]
        super().__init__(placeholder='Select a VPS to manage',min_values=1,max_values=1,options=opts or [discord.SelectOption(label='No VPS found',value='0')],disabled=not bool(opts))
    async def callback(self,i):
        v=get_vps(int(self.values[0])); require_access(v,i.user.id)
        await i.response.send_message(embed=vps_embed(v),view=ManageView(v['id']),ephemeral=True)
class VPSListView(discord.ui.View):
    def __init__(self,uid): super().__init__(timeout=120); self.add_item(VPSSelect(uid))

# ---------------------------- commands ---------------------------------
@bot.event
async def on_ready():
    log.info('Logged in as %s (%s)',bot.user,bot.user.id)
    try: await bot.change_presence(activity=discord.Game(name=f'{PREFIX}help | Azmal Docker VPS'))
    except Exception: pass

@bot.command(name='create')
@admin_check()
async def create_cmd(ctx, ram: int, cpu: float, disk: int, target: discord.Member=None):
    """Create a VPS: !create RAM_GB CPU_CORES DISK_GB [@member]"""
    target=target or ctx.author
    if ram<1 or cpu<1 or disk<1: return await ctx.reply('Usage: `!create 1 1 10 [@member]`')
    await ctx.reply(f'Choose OS for VPS for {target.mention}:',view=OSView(ram,cpu,disk,target.id),mention_author=False)

@bot.command(name='manage')
async def manage_cmd(ctx): await ctx.reply('Select a VPS:',view=VPSListView(ctx.author.id),mention_author=False)

@bot.command(name='vps')
async def vps_cmd(ctx):
    rows=q('SELECT * FROM vps ORDER BY id DESC') if is_admin(ctx.author.id) else q('SELECT * FROM vps WHERE owner_id=? ORDER BY id DESC',(ctx.author.id,))
    if not rows: return await ctx.reply('No VPS found.')
    lines=[f"`#{r['id']}` **{r['name']}** · {IMAGE_LABELS[r['os_key']]} · `{state(dict(r))}`" for r in rows[:30]]
    await ctx.reply(embed=embed('Your VPS', '\n'.join(lines)))

@bot.command(name='admin-add')
async def admin_add(ctx, member: discord.Member):
    if not is_owner(ctx.author.id): return await ctx.reply('Only the bot owner can add bot admins.')
    if is_owner(member.id): return await ctx.reply('The bot owner is already an admin.')
    q('INSERT OR IGNORE INTO admins(user_id,added_by,added_at) VALUES(?,?,?)',(member.id,ctx.author.id,time.time()))
    await ctx.reply(f'{member.mention} is now a bot admin.')
@bot.command(name='admin-remove')
async def admin_remove(ctx, member: discord.Member):
    if not is_owner(ctx.author.id): return await ctx.reply('Only the bot owner can remove bot admins.')
    q('DELETE FROM admins WHERE user_id=?',(member.id,)); await ctx.reply(f'Removed {member.mention} from bot admins.')
@bot.command(name='admin-list')
async def admin_list(ctx):
    if not is_owner(ctx.author.id): return await ctx.reply('Only the bot owner can list bot admins.')
    rows=q('SELECT user_id FROM admins ORDER BY added_at')
    await ctx.reply('**Bot admins:**\n'+('\n'.join(f'<@{r["user_id"]}> (`{r["user_id"]}`)' for r in rows) or 'No additional admins.'))

@bot.command(name='delete')
@admin_check()
async def delete_cmd(ctx, vid: int):
    v=get_vps(vid); await ctx.reply(f'Confirm deletion of **{v["name"]}**:',view=ConfirmDelete(v))

@bot.command(name='renew')
@admin_check()
async def renew_cmd(ctx, vid:int, days:int):
    if days<1 or days>3650: return await ctx.reply('Days must be between 1 and 3650.')
    v=get_vps(vid); expiry=max(v['expires_at'] or time.time(),time.time())+days*86400
    q('UPDATE vps SET expires_at=? WHERE id=?',(expiry,vid)); await ctx.reply(f'VPS #{vid} renewed until <t:{int(expiry)}:F>.')

@bot.command(name='help')
async def help_cmd(ctx):
    e=embed('Azmal Docker VPS Manager',f'**Prefix:** `{PREFIX}`\n**VPS runtime:** Docker containers\n**SSH:** Ed25519 key authentication only\n**Console:** Disabled\n**Remote access:** SSH keys, SSHX and optional Tailscale')
    e.add_field(name='User commands',value='`!vps` — list your VPS\n`!manage` — open VPS controls\n`!help` — this help',inline=False)
    if is_admin(ctx.author.id): e.add_field(name='Bot admin commands',value='`!create 1 1 10 [@member]`\n`!delete <id>`\n`!renew <id> <days>`',inline=False)
    if is_owner(ctx.author.id): e.add_field(name='Owner-only commands',value='`!admin-add @user`\n`!admin-remove @user`\n`!admin-list`',inline=False)
    await ctx.reply(embed=e)

@bot.command(name='doctor')
@admin_check()
async def doctor_cmd(ctx):
    checks=[]
    rc,out=docker('version','--format','{{.Server.Version}}',check=False); checks.append(('Docker daemon',out if rc==0 else 'NOT AVAILABLE'))
    rc,out=docker('info','--format','{{.Driver}}',check=False); checks.append(('Storage driver',out if rc==0 else 'unknown'))
    for k,tag in IMAGE_TAGS.items():
        rc,out=docker('image','inspect','-f','{{.Id}}',tag,check=False); checks.append((IMAGE_LABELS[k], 'ready' if rc==0 else 'image missing; run build-images.sh'))
    checks.append(('SSHX', 'runs inside each Docker VPS using curl installer'))
    checks.append(('Tailscale', 'per-user auth key: enter it with Connect Tailscale in VPS controls'))
    await ctx.reply(embed=embed('Azmal VPS Doctor','\n'.join(f'**{k}:** `{v}`' for k,v in checks)))

@bot.event
async def on_command_error(ctx,error):
    if isinstance(error,commands.CommandNotFound): return
    if isinstance(error,commands.CheckFailure): return await ctx.reply(str(error) or 'Permission denied.')
    if isinstance(error,commands.MissingRequiredArgument): return await ctx.reply(f'Missing argument. Use `{PREFIX}help`.')
    if isinstance(error,commands.BadArgument): return await ctx.reply(f'Invalid argument. Use `{PREFIX}help`.')
    log.exception('Command error',exc_info=error)
    await ctx.reply(f'Error: {str(error)[:1200]}')

async def main():
    if not TOKEN: raise SystemExit('DISCORD_TOKEN is missing. Copy .env.example to .env and configure it.')
    if not OWNER_ID: raise SystemExit('BOT_OWNER_ID is missing or invalid in .env.')
    await bot.start(TOKEN)

if __name__=='__main__':
    try: asyncio.run(main())
    except KeyboardInterrupt: pass
