#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Sho3eb ERP — local device bridge (وسيط الأجهزة المحلي)

Runs on any PC inside the branch network (Windows / Linux / macOS, Python 3.8+) and links local devices to the ERP:
  * attendance / fingerprint / face terminals: ZKTeco (TCP 4370 pull, or ADMS push), Hikvision (ISAPI), Dahua (HTTP CGI),
    Suprema BioStar 2, and any other brand through an export folder (CSV / TXT / DAT files)
      - pulls the punches and writes them to the ERP (raw log + employee punches + daily attendance)
      - sends employees to the devices, starts finger / face enrollment, copies templates between devices of a branch
  * smart label scales: writes the PLU list into the scale software import folder, or sends it to the scale over TCP

Setup (once) — in the ERP: Device Center → «ربط وسيط جديد» gives a one-time pairing code, then on this PC:
    python sho3eb-bridge.py --pair SHB1-xxxxxxxx      # links the bridge and registers it to start automatically
Other options:
    python sho3eb-bridge.py                # run in the foreground
    python sho3eb-bridge.py --service      # (re)register automatic start with Windows / Linux
    python sho3eb-bridge.py --setup        # manual setup with a user name and password
The ZKTeco library (pyzk) is installed automatically the first time a ZKTeco device is added.

The password you type stays on this PC (sho3eb-bridge.json next to this file). Use a dedicated user with HR permissions.
"""
import json, os, sys, time, socket, threading, base64, re, hashlib, traceback, getpass, glob, uuid
import urllib.request, urllib.error, urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "1.2"
MAIN_URL = "https://ggkofxjfiijbdhqgelog.supabase.co"
MAIN_KEY = "sb_publishable_IPH9d0mbj7fzAG9bj6eXCA_JPpzVbKH"
HERE = os.path.dirname(os.path.abspath(__file__))
CFG_PATH = os.path.join(HERE, "sho3eb-bridge.json")
STATE_PATH = os.path.join(HERE, "sho3eb-bridge-state.json")
LOG_PATH = os.path.join(HERE, "sho3eb-bridge.log")
LOCK = threading.Lock()


def log(*a):
    line = datetime.now().strftime("%Y-%m-%d %H:%M:%S") + "  " + " ".join(str(x) for x in a)
    print(line, flush=True)
    try:
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
        if os.path.getsize(LOG_PATH) > 5_000_000:
            os.replace(LOG_PATH, LOG_PATH + ".1")
    except Exception:
        pass


def jload(p, d):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return d


def jsave(p, o):
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(o, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


# --------------------------------------------------------------------------------------------- ERP client
class ERP:
    def __init__(self, cfg):
        self.cfg = cfg
        self.srv = cfg.get("server") or None
        self.token = cfg.get("token") or ""

    def _post(self, url, key, body, timeout=40):
        h = {"Content-Type": "application/json"}
        if key:
            h["apikey"] = key
            h["Authorization"] = "Bearer " + key
        req = urllib.request.Request(url, data=json.dumps(body).encode("utf-8"), headers=h, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                t = r.read().decode("utf-8")
                return json.loads(t) if t else None
        except urllib.error.HTTPError as e:
            t = e.read().decode("utf-8", "replace")
            try:
                j = json.loads(t)
                msg = j.get("message") or j.get("error") or t
            except Exception:
                msg = t
            raise RuntimeError("HTTP %s: %s" % (e.code, msg))

    def base(self):
        s = self.srv or {}
        u = (s.get("url") or "").rstrip("/")
        return u + "/rest/v1" if s.get("kind") == "supabase" else u

    def resolve(self):
        r = self._post(MAIN_URL + "/rest/v1/rpc/erp_resolve", MAIN_KEY, {"_key": self.cfg["company"]})
        if not r or not r.get("server"):
            raise RuntimeError("company not found: " + self.cfg["company"])
        self.srv = r["server"]
        self.cfg["server"] = self.srv
        self.cfg["company_id"] = r.get("id")
        self.cfg["company_name"] = r.get("name")

    def login(self):
        if not self.srv:
            self.resolve()
        r = self._post(self.base() + "/rpc/erp_login2", self.srv.get("key"),
                       {"_username": self.cfg["username"], "_password": self.cfg["password"], "_company": self.cfg["company_id"]})
        if not r or not r.get("token"):
            raise RuntimeError("login failed: " + str((r or {}).get("error") or r))
        self.token = r["token"]
        self.cfg["token"] = self.token
        jsave(CFG_PATH, self.cfg)
        log("signed in to", self.cfg.get("company_name") or self.cfg["company"], "as", self.cfg["username"])

    def rpc(self, fn, args, retry=True):
        if not self.token:
            self.login()
        a = dict(args)
        a["_token"] = self.token
        try:
            return self._post(self.base() + "/rpc/" + fn, self.srv.get("key"), a)
        except RuntimeError as e:
            m = str(e)
            if retry and re.search(r"AUTH|TOKEN|SESSION|401|403|NOT_LOGGED|JWT", m, re.I):
                self.token = ""
                self.login()
                return self.rpc(fn, args, False)
            if retry and re.search(r"MOVED|50[234]", m):
                self.srv = None
                self.resolve()
                return self.rpc(fn, args, False)
            raise

    def list(self, coll):
        rows = self.rpc("erp_list", {"_collection": coll}) or []
        out = []
        for r in rows:
            d = dict(r.get("data") or {})
            d["_id"] = r.get("id")
            out.append(d)
        return out

    def get_many(self, coll, ids):
        if not ids:
            return []
        rows = self.rpc("erp_get_many", {"_collection": coll, "_ids": list(ids)}) or []
        return [dict(r.get("data") or {}, _id=r.get("id")) for r in rows]

    def put(self, coll, id_, data):
        d = {k: v for k, v in data.items() if not k.startswith("_")}
        r = self.rpc("erp_put", {"_collection": coll, "_id": id_ or "", "_data": d})
        return (r or {}).get("id")

    def put_many(self, coll, rows):
        for i in range(0, len(rows), 200):
            chunk = [{"id": x[0], "data": {k: v for k, v in x[1].items() if not k.startswith("_")}} for x in rows[i:i + 200]]
            self.rpc("erp_put_many", {"_collection": coll, "_rows": chunk})


# --------------------------------------------------------------------------------------------- helpers
def day_no(dt):
    """ERP date = days since 1970-01-01 (local calendar day of the punch)."""
    return (datetime(dt.year, dt.month, dt.day) - datetime(1970, 1, 1)).days


def epoch_ms(dt, tzh):
    return int((dt - timedelta(hours=tzh) - datetime(1970, 1, 1)).total_seconds() * 1000)


def http_open(url, user=None, pw=None, data=None, method=None, headers=None, timeout=20):
    h = dict(headers or {})
    req = urllib.request.Request(url, data=data, headers=h, method=method)
    handlers = []
    if user:
        pm = urllib.request.HTTPPasswordMgrWithDefaultRealm()
        pm.add_password(None, url, user, pw or "")
        handlers += [urllib.request.HTTPDigestAuthHandler(pm), urllib.request.HTTPBasicAuthHandler(pm)]
    import ssl
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # local devices use self-signed certificates
    handlers.append(urllib.request.HTTPSHandler(context=ctx))
    op = urllib.request.build_opener(*handlers)
    with op.open(req, timeout=timeout) as r:
        return r.read()


def need_pyzk():
    try:
        from zk import ZK
        return ZK
    except ImportError:
        pass
    if not getattr(need_pyzk, "tried", False):
        need_pyzk.tried = True
        import subprocess
        log("installing pyzk (ZKTeco library)…")
        try:
            subprocess.run([sys.executable, "-m", "pip", "install", "--user", "pyzk"], check=False, timeout=300,
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except Exception as e:
            log("pip failed:", e)
        try:
            import importlib, site
            importlib.invalidate_caches()
            try:
                sys.path.append(site.getusersitepackages())
            except Exception:
                pass
            from zk import ZK
            log("pyzk installed")
            return ZK
        except ImportError:
            pass
    raise RuntimeError("تعذّر تثبيت مكتبة ZKTeco تلقائيًا — نفّذ على جهاز الوسيط:  python -m pip install pyzk")


VERIFY = {0: "password", 1: "finger", 2: "card", 3: "password", 4: "card", 15: "face", 9: "face", 25: "palm"}


# --------------------------------------------------------------------------------------------- device drivers
class Driver:
    def __init__(self, dev, bridge):
        self.d = dev
        self.b = bridge
        self.tz = float(dev.get("tz", 3) or 3)

    def base(self):
        sch = "https" if self.d.get("https") else "http"
        port = self.d.get("port")
        return "%s://%s%s" % (sch, self.d.get("ip"), (":" + str(port)) if port else "")

    def pull(self, since):  # -> list of (pin, datetime, verify, state)
        return []

    def push_user(self, u):
        raise NotImplementedError("غير مدعوم لهذا النوع — أضف الموظف من قائمة الجهاز")

    def delete_user(self, pin):
        raise NotImplementedError("غير مدعوم لهذا النوع")

    def enroll(self, pin, kind, finger):
        raise NotImplementedError("التسجيل يتم من قائمة الجهاز لهذا النوع")

    def users(self):
        return []

    def get_templates(self, pin):
        return []

    def put_templates(self, u, tpls):
        raise NotImplementedError("نسخ البصمات غير مدعوم لهذا النوع")

    def face_photo(self, pin, jpg_b64):
        raise NotImplementedError("إضافة الوجه من صورة غير مدعومة لهذا النوع")

    def set_time(self, dt):
        raise NotImplementedError("ضبط الوقت غير مدعوم لهذا النوع")

    def now_local(self):
        return datetime.utcnow() + timedelta(hours=self.tz)


class ZKDriver(Driver):
    """ZKTeco and compatible (Biotime, ZK SpeedFace, MB, K40, iClock, Uface…) over TCP/UDP 4370 using pyzk."""

    def conn(self):
        ZK = need_pyzk()
        z = ZK(self.d.get("ip"), port=int(self.d.get("port") or 4370), timeout=15,
               password=int(self.d.get("commKey") or 0), force_udp=bool(self.d.get("udp")), ommit_ping=True)
        return z.connect()

    def pull(self, since):
        c = self.conn()
        out = []
        try:
            c.disable_device()
            for a in c.get_attendance() or []:
                if since and a.timestamp <= since:
                    continue
                out.append((str(a.user_id), a.timestamp, VERIFY.get(getattr(a, "punch", 1), "finger"), getattr(a, "status", 0)))
            if self.d.get("clearAfter") and out:
                c.clear_attendance()
        finally:
            try:
                c.enable_device()
            finally:
                c.disconnect()
        return out

    def _find(self, c, pin):
        for u in c.get_users() or []:
            if str(u.user_id) == str(pin):
                return u
        return None

    def push_user(self, u):
        c = self.conn()
        try:
            ex = self._find(c, u["pin"])
            uid = ex.uid if ex else None
            c.set_user(uid=uid, name=(u.get("name") or "")[:24], privilege=0, password=str(u.get("pw") or ""), group_id="",
                       user_id=str(u["pin"]), card=int(u.get("card") or 0))
        finally:
            c.disconnect()

    def delete_user(self, pin):
        c = self.conn()
        try:
            c.delete_user(user_id=str(pin))
        finally:
            c.disconnect()

    def enroll(self, pin, kind, finger):
        if kind != "finger":
            raise RuntimeError("تسجيل الوجه على ZKTeco عبر TCP غير متاح — استخدم وضع ADMS أو قائمة الجهاز")
        c = self.conn()
        try:
            ex = self._find(c, pin)
            if not ex:
                raise RuntimeError("الموظف غير موجود على الجهاز — أرسله أولًا")
            ok = c.enroll_user(uid=ex.uid, temp_id=int(finger or 0), user_id=str(pin))
            if not ok:
                raise RuntimeError("لم يكتمل التسجيل على الجهاز")
        finally:
            c.disconnect()

    def users(self):
        c = self.conn()
        try:
            fps = {}
            for t in c.get_templates() or []:
                fps.setdefault(t.uid, []).append(t.fid)
            return [{"pin": str(u.user_id), "name": u.name, "card": u.card, "fp": sorted(fps.get(u.uid, []))} for u in c.get_users() or []]
        finally:
            c.disconnect()

    def get_templates(self, pin):
        c = self.conn()
        try:
            ex = self._find(c, pin)
            if not ex:
                return []
            out = []
            for fid in range(10):
                t = c.get_user_template(uid=ex.uid, temp_id=fid, user_id=str(pin))
                if t:
                    out.append({"fid": fid, "tmp": base64.b64encode(t.template).decode(), "valid": t.valid})
            return out
        finally:
            c.disconnect()

    def put_templates(self, u, tpls):
        from zk.finger import Finger
        c = self.conn()
        try:
            ex = self._find(c, u["pin"])
            if not ex:
                c.set_user(name=(u.get("name") or "")[:24], privilege=0, user_id=str(u["pin"]))
                ex = self._find(c, u["pin"])
            fingers = [Finger(ex.uid, int(t["fid"]), int(t.get("valid", 1)), base64.b64decode(t["tmp"])) for t in tpls if t.get("tmp")]
            if fingers:
                c.save_user_template(ex, fingers)
        finally:
            c.disconnect()


def _zk_set_time(self, dt):
    c = self.conn()
    try:
        c.set_time(dt)
    finally:
        c.disconnect()


ZKDriver.set_time = _zk_set_time


class HikDriver(Driver):
    """Hikvision access control / attendance terminals (DS-K1T…, MinMoe) over ISAPI (HTTP digest)."""

    def req(self, path, body=None, method=None, xml=False, timeout=25):
        data = None
        h = {}
        if body is not None:
            data = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
            h["Content-Type"] = "application/xml" if xml else "application/json"
        r = http_open(self.base() + path, self.d.get("user"), self.d.get("pass"), data, method or ("POST" if data else "GET"), h, timeout)
        t = r.decode("utf-8", "replace")
        try:
            return json.loads(t)
        except Exception:
            return t

    def pull(self, since):
        now = datetime.utcnow() + timedelta(hours=self.tz)
        st = since or (now - timedelta(days=int(self.d.get("backDays") or 3)))
        tzs = "%+03d:00" % int(self.tz)
        out, pos, sid = [], 0, uuid.uuid4().hex[:12]
        conds = [(0, 0), (5, 75), (5, 38), (5, 1)]
        for major, minor in conds:
            pos = 0
            got = False
            while True:
                q = {"AcsEventCond": {"searchID": sid, "searchResultPosition": pos, "maxResults": 30, "major": major, "minor": minor,
                                      "startTime": st.strftime("%Y-%m-%dT%H:%M:%S") + tzs, "endTime": now.strftime("%Y-%m-%dT%H:%M:%S") + tzs}}
                try:
                    r = self.req("/ISAPI/AccessControl/AcsEvent?format=json", q)
                except Exception:
                    break
                ev = (r or {}).get("AcsEvent") or {}
                L = ev.get("InfoList") or []
                for e in L:
                    pin = e.get("employeeNoString") or str(e.get("employeeNo") or "")
                    if not pin:
                        continue
                    t = datetime.strptime(e["time"][:19], "%Y-%m-%dT%H:%M:%S")
                    if since and t <= since:
                        continue
                    vm = (e.get("currentVerifyMode") or "").lower()
                    v = "face" if "face" in vm else "finger" if "fp" in vm or "finger" in vm else "card" if "card" in vm else "device"
                    out.append((pin, t, v, e.get("attendanceStatus") or ""))
                    got = True
                pos += len(L)
                if not L or ev.get("responseStatusStrg") != "MORE":
                    break
            if got and major == 0:
                break
        seen, res = set(), []
        for x in out:
            k = (x[0], x[1])
            if k not in seen:
                seen.add(k)
                res.append(x)
        return res

    def push_user(self, u):
        info = {"UserInfo": {"employeeNo": str(u["pin"]), "name": (u.get("name") or "")[:32], "userType": "normal",
                             "Valid": {"enable": True, "beginTime": "2020-01-01T00:00:00", "endTime": "2037-12-31T23:59:59"},
                             "doorRight": "1", "RightPlan": [{"doorNo": 1, "planTemplateNo": "1"}]}}
        try:
            self.req("/ISAPI/AccessControl/UserInfo/SetUp?format=json", info, "PUT")
        except Exception:
            try:
                self.req("/ISAPI/AccessControl/UserInfo/Record?format=json", info)
            except Exception:
                self.req("/ISAPI/AccessControl/UserInfo/Modify?format=json", info, "PUT")
        if u.get("card"):
            try:
                self.req("/ISAPI/AccessControl/CardInfo/SetUp?format=json", {"CardInfo": {"employeeNo": str(u["pin"]), "cardNo": str(u["card"]), "cardType": "normalCard"}}, "PUT")
            except Exception:
                pass

    def delete_user(self, pin):
        self.req("/ISAPI/AccessControl/UserInfo/Delete?format=json", {"UserInfoDelCond": {"EmployeeNoList": [{"employeeNo": str(pin)}]}}, "PUT")

    def enroll(self, pin, kind, finger):
        ns = 'version="2.0" xmlns="http://www.isapi.org/ver20/XMLSchema"'
        if kind == "finger":
            fno = int(finger or 0) + 1
            r = self.req("/ISAPI/AccessControl/CaptureFingerPrint", '<CaptureFingerPrintCond %s><fingerNo>%d</fingerNo></CaptureFingerPrintCond>' % (ns, fno), xml=True, timeout=60)
            m = re.search(r"<fingerData>([^<]+)</fingerData>", r if isinstance(r, str) else json.dumps(r))
            if not m:
                raise RuntimeError("لم يُلتقط الإصبع — ضع الإصبع على قارئ الجهاز عند الطلب")
            self.req("/ISAPI/AccessControl/FingerPrintDownload?format=json", {"FingerPrintCfg": {"employeeNo": str(pin), "enableCardReader": [1], "fingerPrintID": fno, "fingerType": "normalFP", "fingerData": m.group(1)}})
            return {"tmp": m.group(1), "fid": fno - 1}
        r = self.req("/ISAPI/AccessControl/CaptureFaceData", '<CaptureFaceDataCond %s><captureInfrared>false</captureInfrared><dataType>url</dataType></CaptureFaceDataCond>' % ns, xml=True, timeout=60)
        s = r if isinstance(r, str) else json.dumps(r)
        m = re.search(r"<faceDataUrl>([^<]+)</faceDataUrl>", s)
        if not m:
            raise RuntimeError("لم يُلتقط الوجه — قف أمام كاميرا الجهاز عند الطلب")
        self.req("/ISAPI/Intelligent/FDLib/FaceDataRecord?format=json", {"faceLibType": "blackFD", "FDID": "1", "FPID": str(pin), "faceURL": m.group(1)})
        return {"face": True}

    def face_photo(self, pin, jpg_b64):
        bnd = "----sho3eb" + uuid.uuid4().hex
        meta = json.dumps({"faceLibType": "blackFD", "FDID": "1", "FPID": str(pin)})
        body = ("--%s\r\nContent-Disposition: form-data; name=\"FaceDataRecord\";\r\nContent-Type: application/json\r\n\r\n%s\r\n--%s\r\n"
                "Content-Disposition: form-data; name=\"img\"; filename=\"face.jpg\";\r\nContent-Type: image/jpeg\r\n\r\n" % (bnd, meta, bnd)).encode()
        body += base64.b64decode(jpg_b64) + ("\r\n--%s--\r\n" % bnd).encode()
        http_open(self.base() + "/ISAPI/Intelligent/FDLib/FaceDataRecord?format=json", self.d.get("user"), self.d.get("pass"), body, "POST",
                  {"Content-Type": "multipart/form-data; boundary=" + bnd}, 40)

    def users(self):
        out, pos = [], 0
        while True:
            r = self.req("/ISAPI/AccessControl/UserInfo/Search?format=json", {"UserInfoSearchCond": {"searchID": "u1", "searchResultPosition": pos, "maxResults": 30}})
            s = (r or {}).get("UserInfoSearch") or {}
            L = s.get("UserInfo") or []
            for u in L:
                out.append({"pin": u.get("employeeNo"), "name": u.get("name"), "fp": list(range(int(u.get("numOfFP") or 0))), "face": int(u.get("numOfFace") or 0) > 0, "card": int(u.get("numOfCard") or 0)})
            pos += len(L)
            if not L or s.get("responseStatusStrg") != "MORE":
                break
        return out


def _hik_set_time(self, dt):
    tzh = self.tz
    sign = "-" if tzh >= 0 else "+"      # POSIX style: CST-3:00:00 = UTC+3
    tz = "CST%s%d:%02d:00" % (sign, int(abs(tzh)), int(round((abs(tzh) % 1) * 60)))
    self.req("/ISAPI/System/time", '<?xml version="1.0" encoding="UTF-8"?><Time><timeMode>manual</timeMode><localTime>%s</localTime><timeZone>%s</timeZone></Time>'
             % (dt.strftime("%Y-%m-%dT%H:%M:%S"), tz), "PUT", xml=True)


HikDriver.set_time = _hik_set_time


class DahuaDriver(Driver):
    """Dahua access / attendance terminals (ASI…) over the HTTP CGI API (digest)."""

    def get(self, path, data=None, method=None):
        h = {"Content-Type": "application/json"} if data else {}
        return http_open(self.base() + path, self.d.get("user"), self.d.get("pass"), data, method, h).decode("utf-8", "replace")

    def pull(self, since):
        now = datetime.utcnow() + timedelta(hours=self.tz)
        st = since or (now - timedelta(days=int(self.d.get("backDays") or 3)))
        ts = lambda d: int((d - timedelta(hours=self.tz) - datetime(1970, 1, 1)).total_seconds())
        t = self.get("/cgi-bin/recordFinder.cgi?action=find&name=AccessControlCardRec&StartTime=%d&EndTime=%d&count=1000" % (ts(st), ts(now)))
        recs = {}
        for line in t.splitlines():
            m = re.match(r"records\[(\d+)\]\.(\w+)=(.*)", line.strip())
            if m:
                recs.setdefault(m.group(1), {})[m.group(2)] = m.group(3)
        out = []
        for r in recs.values():
            pin = r.get("UserID") or r.get("CardNo")
            if not pin or r.get("Status", "1") == "0":
                continue
            dt = datetime(1970, 1, 1) + timedelta(seconds=int(r.get("CreateTime") or 0), hours=self.tz)
            if since and dt <= since:
                continue
            mth = r.get("Method", "")
            out.append((pin, dt, {"1": "card", "15": "face", "4": "finger", "6": "finger"}.get(mth, "device"), r.get("Type", "")))
        return out

    def push_user(self, u):
        body = json.dumps({"UserList": [{"UserID": str(u["pin"]), "UserName": (u.get("name") or "")[:32], "UserType": 0, "Authority": 2,
                                         "Doors": [0], "TimeSections": [255], "ValidFrom": "2020-01-01 00:00:00", "ValidTo": "2037-12-31 23:59:59"}]}).encode()
        self.get("/cgi-bin/AccessUser.cgi?action=insertMulti", body, "POST")

    def delete_user(self, pin):
        self.get("/cgi-bin/AccessUser.cgi?action=removeMulti&UserIDList[0]=" + urllib.parse.quote(str(pin)))


def _dh_set_time(self, dt):
    self.get("/cgi-bin/global.cgi?action=setCurrentTime&time=" + urllib.parse.quote(dt.strftime("%Y-%m-%d %H:%M:%S")))


DahuaDriver.set_time = _dh_set_time


class SupremaDriver(Driver):
    """Suprema devices through the BioStar 2 server API."""

    def sess(self):
        body = json.dumps({"User": {"login_id": self.d.get("user"), "password": self.d.get("pass")}}).encode()
        req = urllib.request.Request(self.base() + "/api/login", data=body, headers={"Content-Type": "application/json"}, method="POST")
        import ssl
        ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        with urllib.request.urlopen(req, timeout=20, context=ctx) as r:
            return r.headers.get("bs-session-id"), ctx

    def pull(self, since):
        sid, ctx = self.sess()
        now = datetime.utcnow()
        st = (since - timedelta(hours=self.tz)) if since else now - timedelta(days=int(self.d.get("backDays") or 3))
        q = {"Query": {"limit": 5000, "conditions": [{"column": "datetime", "operator": 3, "values": [st.strftime("%Y-%m-%dT%H:%M:%S.000Z"), now.strftime("%Y-%m-%dT%H:%M:%S.000Z")]}],
                       "orders": [{"column": "datetime", "descending": False}]}}
        req = urllib.request.Request(self.base() + "/api/events/search", data=json.dumps(q).encode(), headers={"Content-Type": "application/json", "bs-session-id": sid}, method="POST")
        with urllib.request.urlopen(req, timeout=40, context=ctx) as r:
            j = json.loads(r.read().decode())
        out = []
        dev_ids = set(str(x) for x in (self.d.get("subIds") or []))
        for e in ((j.get("EventCollection") or {}).get("rows") or []):
            u = (e.get("user_id") or {}).get("user_id")
            if not u:
                continue
            if dev_ids and str((e.get("device_id") or {}).get("id")) not in dev_ids:
                continue
            code = str((e.get("event_type_id") or {}).get("code") or "")
            if not code.startswith("4"):   # 4xxx = identify / verify success
                continue
            dt = datetime.strptime(e["datetime"][:19], "%Y-%m-%dT%H:%M:%S") + timedelta(hours=self.tz)
            out.append((u, dt, "face" if code.startswith("48") else "finger", ""))
        return out


class FolderDriver(Driver):
    """Any brand: the device / its software exports punches to a folder (USB or scheduled export). Lines like
       PIN, date time [, status, verify]  — separators: tab , ; or spaces. Processed files are renamed *.done"""

    def pull(self, since):
        folder = self.d.get("path") or ""
        out = []
        for f in sorted(glob.glob(os.path.join(folder, "*"))):
            if f.endswith(".done") or os.path.isdir(f):
                continue
            try:
                raw = open(f, "rb").read()
                txt = raw.decode("utf-16") if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else raw.decode("utf-8-sig", "replace")
                out += parse_lines(txt)
                os.replace(f, f + ".done")
            except Exception as e:
                log("folder file error", f, e)
        return [x for x in out if not since or x[1] > since]


def parse_lines(txt):
    out = []
    for line in txt.splitlines():
        line = line.strip()
        if not line:
            continue
        m = re.match(r"^\s*\"?(\w+)\"?\s*[\t,;| ]+\s*\"?(\d{4}[-/]\d{1,2}[-/]\d{1,2})[ T](\d{1,2}:\d{2}(?::\d{2})?)\"?(.*)$", line)
        if not m:
            m2 = re.match(r"^\s*\"?(\d{4}[-/]\d{1,2}[-/]\d{1,2})[ T](\d{1,2}:\d{2}(?::\d{2})?)\"?\s*[\t,;| ]+\s*\"?(\w+)\"?(.*)$", line)
            if not m2:
                continue
            pin, d, t, rest = m2.group(3), m2.group(1), m2.group(2), m2.group(4)
        else:
            pin, d, t, rest = m.group(1), m.group(2), m.group(3), m.group(4)
        d = d.replace("/", "-")
        if len(t) == 5:
            t += ":00"
        try:
            dt = datetime.strptime(d + " " + t, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            continue
        parts = [p for p in re.split(r"[\t,;| ]+", rest.strip()) if p]
        state = parts[0] if parts else ""
        ver = VERIFY.get(int(parts[1]), "device") if len(parts) > 1 and parts[1].isdigit() else "device"
        out.append((pin, dt, ver, state))
    return out


DRIVERS = {"zk": ZKDriver, "hik": HikDriver, "dahua": DahuaDriver, "suprema": SupremaDriver, "folder": FolderDriver}


# --------------------------------------------------------------------------------------------- ADMS push server (ZKTeco cloud / push firmware)
class ADMS:
    def __init__(self, bridge, port):
        self.b = bridge
        self.port = port
        self.queue = {}      # SN -> [command lines]
        self.cid = int(time.time()) % 100000

    def add(self, sn, cmd):
        with LOCK:
            self.cid += 1
            self.queue.setdefault(sn, []).append("C:%d:%s" % (self.cid, cmd))

    def start(self):
        adms = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, txt, code=200):
                b = txt.encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(b)))
                self.end_headers()
                self.wfile.write(b)

            def do_GET(self):
                u = urllib.parse.urlparse(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                sn = q.get("SN", "")
                adms.b.seen_sn(sn, self.client_address[0])
                if u.path.endswith("/cdata"):
                    dev = adms.b.dev_by_sn(sn)
                    tz = int(float((dev or {}).get("tz", 3) or 3))
                    return self._send("GET OPTION FROM: %s\nATTLOGStamp=None\nOPERLOGStamp=9999\nATTPHOTOStamp=None\nErrorDelay=30\nDelay=10\n"
                                      "TransTimes=00:00;14:05\nTransInterval=1\nTransFlag=TransData AttLog\tOpLog\tEnrollUser\tChgUser\tEnrollFP\tChgFP\tFACE\tUserPic\n"
                                      "TimeZone=%d\nRealtime=1\nEncrypt=None\n" % (sn, tz))
                if u.path.endswith("/getrequest"):
                    with LOCK:
                        L = adms.queue.pop(sn, [])
                    return self._send("\n".join(L) + "\n" if L else "OK")
                return self._send("OK")

            def do_POST(self):
                u = urllib.parse.urlparse(self.path)
                q = dict(urllib.parse.parse_qsl(u.query))
                sn = q.get("SN", "")
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n).decode("utf-8", "replace") if n else ""
                adms.b.seen_sn(sn, self.client_address[0])
                try:
                    if u.path.endswith("/cdata"):
                        tb = q.get("table", "")
                        if tb == "ATTLOG":
                            recs = []
                            for line in body.splitlines():
                                p = line.split("\t")
                                if len(p) >= 2 and p[0].strip():
                                    try:
                                        dt = datetime.strptime(p[1].strip(), "%Y-%m-%d %H:%M:%S")
                                    except ValueError:
                                        continue
                                    ver = VERIFY.get(int(p[3]), "finger") if len(p) > 3 and p[3].strip().isdigit() else "finger"
                                    recs.append((p[0].strip(), dt, ver, p[2].strip() if len(p) > 2 else ""))
                            adms.b.ingest_sn(sn, recs)
                            return self._send("OK: %d" % len(recs))
                        if tb in ("OPERLOG", "BIODATA", "USERINFO"):
                            adms.b.adms_oper(sn, body)
                            return self._send("OK: %d" % len(body.splitlines()))
                        return self._send("OK")
                    if u.path.endswith("/devicecmd"):
                        adms.b.adms_ack(sn, body)
                        return self._send("OK")
                except Exception as e:
                    log("ADMS error", e)
                return self._send("OK")

        srv = ThreadingHTTPServer(("0.0.0.0", self.port), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        log("ADMS push server listening on port", self.port, "— set the device cloud server to this PC's IP and port")


# --------------------------------------------------------------------------------------------- bridge
class Bridge:
    def __init__(self, cfg):
        self.cfg = cfg
        self.erp = ERP(cfg)
        self.state = jload(STATE_PATH, {"last": {}, "sn": {}})
        self.devs = []
        self.all_devs = []
        self.auto = {}
        self.emps = None
        self.emps_t = 0
        self.adms = None
        self.status = {}
        self.agent_id = cfg.get("agent_id") or ("ag_" + hashlib.sha1((socket.gethostname() + cfg.get("name", "")).encode()).hexdigest()[:10])
        cfg["agent_id"] = self.agent_id

    # ---- devices / employees
    def load_devs(self):
        L = [d for d in self.erp.list("att_dev") if d.get("active", True)]
        self.all_devs = L
        mine = [d for d in L if not d.get("agent") or d.get("agent") == self.agent_id]
        self.devs = mine
        try:
            r = self.erp.get_many("kv", ["devauto"])
            self.auto = (r[0].get("v") if r else None) or {}
        except Exception:
            self.auto = {}

    def in_scope(self, d, e):
        if d.get("scope") == "emps":
            return e["_id"] in (d.get("emps") or [])
        if d.get("scope") == "branch" and d.get("branches"):
            return e.get("branchId") in d.get("branches")
        return True

    def spread_templates(self, src, emp_id, u, tpls):
        """Copy templates captured on one device to every other device of the employee (same brand family)."""
        if not tpls or not (self.auto or {}).get("copyTpl"):
            return 0
        e = next((x for x in self.employees() if x["_id"] == emp_id), None)
        if not e:
            return 0
        n = 0
        for d2 in getattr(self, "all_devs", []):
            if d2["_id"] == src["_id"] or d2.get("brand") not in ("zk", "zkadms") or not self.in_scope(d2, e):
                continue
            if d2.get("agent") and d2.get("agent") != self.agent_id:
                self.erp.put("dev_cmd", "", {"type": "att_copy", "dev": d2["_id"], "agent": d2.get("agent"), "empId": emp_id, "tpl": tpls,
                                             "user": u, "status": "new", "at": int(time.time() * 1000), "by": "auto"})
            else:
                try:
                    self.exec_cmd({"type": "att_copy", "dev": d2["_id"], "empId": emp_id, "tpl": tpls, "user": u})
                except Exception as ex:
                    log("auto copy to", d2.get("name"), "failed:", ex)
                    continue
            n += 1
        if n:
            log("templates of", e.get("name"), "copied to", n, "device(s)")
        return n

    def time_sync(self, force_dev=None):
        if not force_dev and not (self.auto or {}).get("timeSync"):
            return
        today_s = datetime.now().strftime("%Y-%m-%d")
        for d in self.devs:
            if force_dev and d["_id"] != force_dev:
                continue
            if d.get("brand") not in ("zk", "hik", "dahua"):
                continue
            if not force_dev and self.state.setdefault("tsync", {}).get(d["_id"]) == today_s:
                continue
            drv = DRIVERS[d["brand"]](d, self)
            try:
                drv.set_time(drv.now_local())
                self.state.setdefault("tsync", {})[d["_id"]] = today_s
                jsave(STATE_PATH, self.state)
                log("clock of", d.get("name"), "synchronised")
            except Exception as ex:
                log("time sync", d.get("name"), "failed:", ex)
                if force_dev:
                    raise

    def dev_by_sn(self, sn):
        for d in self.devs:
            if d.get("brand") == "zkadms" and (d.get("sn") or "").strip() == sn:
                return d
        return None

    def seen_sn(self, sn, ip):
        if sn:
            self.state["sn"][sn] = {"ip": ip, "at": int(time.time() * 1000)}

    def employees(self):
        if self.emps is None or time.time() - self.emps_t > 180:
            E = self.erp.list("hr_emp")
            self.emps = E
            self.emps_t = time.time()
        return self.emps

    def pin_map(self):
        m = {}
        for e in self.employees():
            pin = str(e.get("fingerId") or e.get("devPin") or "").strip() or (str(e.get("code") or "").strip() if str(e.get("code") or "").strip().isdigit() else "")
            if pin:
                m[pin.lstrip("0") or "0"] = e
        return m

    # ---- punches → ERP
    def ingest_sn(self, sn, recs):
        d = self.dev_by_sn(sn)
        if not d:
            log("ADMS: unknown device SN", sn, "— add it in the ERP (أجهزة البصمة) with this serial number")
            return
        self.ingest(d, recs)

    def ingest(self, dev, recs):
        if not recs:
            return 0
        tz = float(dev.get("tz", 3) or 3)
        pm = self.pin_map()
        if any((str(r[0]).lstrip("0") or "0") not in pm for r in recs) and time.time() - self.emps_t > 30:
            self.emps = None          # a new employee may have just been added: refresh once
            pm = self.pin_map()
        logs, punches, touched = [], [], {}
        for pin, dt, ver, state in recs:
            key = str(pin).lstrip("0") or "0"
            e = pm.get(key)
            lid = "%s_%s_%s" % (dev["_id"], key, dt.strftime("%Y%m%d%H%M%S"))
            row = {"dev": dev["_id"], "devName": dev.get("name", ""), "pin": str(pin), "empId": e["_id"] if e else "", "date": day_no(dt),
                   "time": dt.strftime("%H:%M"), "ts": dt.strftime("%Y-%m-%d %H:%M:%S"), "at": epoch_ms(dt, tz), "verify": ver, "state": str(state),
                   "branchId": (dev.get("branches") or [""])[0] if dev.get("branches") else "", "agent": self.agent_id, "rx": int(time.time() * 1000)}
            logs.append((lid, row))
            if e:
                if dev.get("scope") == "emps" and dev.get("emps") and e["_id"] not in dev.get("emps"):
                    row["outScope"] = True
                    continue
                punches.append(("dv_" + lid, {"empId": e["_id"], "user": "device", "date": row["date"], "at": row["at"], "time": row["time"],
                                               "type": "device", "slot": "", "kind": ver, "dev": dev["_id"], "devName": dev.get("name", ""), "site": dev.get("name", "")}))
                touched.setdefault((e["_id"], row["date"]), []).append(dt.strftime("%H:%M"))
        self.erp.put_many("att_log", logs)
        if punches:
            self.erp.put_many("hr_punch", punches)
        if touched:
            self.update_att(touched, dev)
        un = len([1 for l in logs if not l[1]["empId"]])
        log("device", dev.get("name"), ":", len(logs), "punches", ("(%d unmatched PIN)" % un) if un else "")
        return len(logs)

    def update_att(self, touched, dev):
        """Daily attendance: first punch = in, last = out; with 4+ punches: in, out, in2, out2 (punches within 2 minutes merged)."""
        att = self.erp.list("hr_att")
        idx = {}
        for a in att:
            idx.setdefault((a.get("empId"), int(a.get("date") or 0)), a)
        rows = []
        for (emp, dno), times in touched.items():
            a = idx.get((emp, dno))
            cur = [a.get(k) for k in ("in", "out", "in2", "out2")] if a else []
            allt = sorted(set([t for t in cur if t] + times))
            mins = []
            for t in allt:
                h, m = map(int, t.split(":"))
                v = h * 60 + m
                if not mins or v - mins[-1] > 2:
                    mins.append(v)
            T = ["%02d:%02d" % (v // 60, v % 60) for v in mins]
            d = {k: v for k, v in (a or {}).items() if not k.startswith("_")} if a else {"empId": emp, "date": dno}
            d.update({"in": T[0] if T else "", "out": "", "in2": "", "out2": ""})
            if len(T) >= 4:
                d.update({"out": T[1], "in2": T[2], "out2": T[-1]})
            elif len(T) >= 2:
                d["out"] = T[-1]
            src = d.get("source") or ""
            if "device" not in src:
                d["source"] = (src + "+device") if src else "device"
            d["devName"] = dev.get("name", "")
            rows.append(((a or {}).get("_id") or "", d))
        for rid, d in rows:
            self.erp.put("hr_att", rid, d)

    # ---- ADMS operation logs: users / templates (kept as backup in the ERP)
    def adms_oper(self, sn, body):
        d = self.dev_by_sn(sn)
        regs = {}
        for line in body.splitlines():
            line = line.strip()
            kv = dict(x.split("=", 1) for x in re.split(r"\t", line.split(" ", 1)[1]) if "=" in x) if " " in line else {}
            if line.startswith("FP ") and kv.get("PIN"):
                regs.setdefault(kv["PIN"], {"fp": {}, "face": False})["fp"][kv.get("FID", "0")] = kv.get("TMP", "")
            elif (line.startswith("FACE ") or line.startswith("BIODATA ")) and kv.get("PIN"):
                regs.setdefault(kv["PIN"], {"fp": {}, "face": False})["face"] = True
        if regs and d:
            pm = self.pin_map()
            for pin, r in regs.items():
                e = pm.get(pin.lstrip("0") or "0")
                if e:
                    tp = [{"fid": int(k), "tmp": v} for k, v in r["fp"].items() if v]
                    self.reg_update(e["_id"], d, fp=[int(x) for x in r["fp"].keys() if str(x).isdigit()], face=r["face"], tpls=tp)
                    if tp:
                        self.spread_templates(d, e["_id"], {"pin": pin, "name": e.get("name", "")}, tp)

    def adms_ack(self, sn, body):
        pass

    def reg_update(self, emp, dev, fp=None, face=None, tpls=None, pin=None):
        try:
            cur = (self.erp.get_many("hr_bioreg", [emp]) or [{}])[0]
        except Exception:
            cur = {}
        cur = {k: v for k, v in cur.items() if not k.startswith("_")}
        cur["empId"] = emp
        if fp is not None:
            cur["fp"] = sorted(set((cur.get("fp") or []) + list(fp)))
        if face:
            cur["face"] = True
        if pin:
            cur["pin"] = str(pin)
        devs = cur.get("devs") or {}
        devs[dev["_id"]] = {"at": int(time.time() * 1000), "name": dev.get("name", "")}
        cur["devs"] = devs
        if tpls:
            old = {str(t.get("fid")): t for t in (cur.get("tpl") or [])}
            for t in tpls:
                old[str(t["fid"])] = t
            cur["tpl"] = list(old.values())
        cur["at"] = int(time.time() * 1000)
        self.erp.put("hr_bioreg", emp, cur)

    # ---- pulling
    def pull_all(self):
        now = time.time()
        for d in self.devs:
            br = d.get("brand")
            if br not in DRIVERS:
                continue
            every = max(15, int(d.get("every") or 60))
            last_try = self.status.get(d["_id"], {}).get("t", 0)
            if now - last_try < every:
                continue
            st = {"t": now}
            try:
                since_s = self.state["last"].get(d["_id"])
                since = datetime.strptime(since_s, "%Y-%m-%d %H:%M:%S") if since_s else None
                recs = DRIVERS[br](d, self).pull(since)
                n = self.ingest(d, recs) if recs else 0
                if recs:
                    self.state["last"][d["_id"]] = max(r[1] for r in recs).strftime("%Y-%m-%d %H:%M:%S")
                    jsave(STATE_PATH, self.state)
                st.update({"ok": True, "n": n})
            except Exception as e:
                st.update({"ok": False, "err": str(e)[:300]})
                log("device", d.get("name"), "error:", e)
            self.status[d["_id"]] = st

    # ---- commands from the ERP (dev_cmd)
    def run_cmds(self):
        try:
            cmds = [c for c in self.erp.list("dev_cmd") if c.get("status") == "new" and (not c.get("agent") or c.get("agent") == self.agent_id)]
        except Exception as e:
            log("commands error", e)
            return
        ids = set(d["_id"] for d in self.devs)
        for c in sorted(cmds, key=lambda x: x.get("at") or 0):
            t = c.get("type", "")
            if t.startswith("att_") and c.get("dev") and c.get("dev") not in ids:
                continue          # a device handled by another bridge
            cid = c["_id"]
            body = {k: v for k, v in c.items() if not k.startswith("_")}
            body.update({"status": "run", "agent": self.agent_id, "runAt": int(time.time() * 1000)})
            self.erp.put("dev_cmd", cid, body)
            try:
                res = self.exec_cmd(c) or "ok"
                body.update({"status": "done", "res": res if isinstance(res, (str, int, float)) else json.dumps(res, ensure_ascii=False)[:2000]})
            except Exception as e:
                body.update({"status": "err", "res": str(e)[:500]})
                log("command", t, "failed:", e)
            body.pop("content", None)
            body.pop("b64", None)
            body.pop("photo", None)
            body["doneAt"] = int(time.time() * 1000)
            self.erp.put("dev_cmd", cid, body)

    def dev(self, id_):
        for d in self.devs:
            if d["_id"] == id_:
                return d
        raise RuntimeError("الجهاز غير مربوط بهذا الوسيط")

    def exec_cmd(self, c):
        t = c.get("type")
        if t == "net_scan":
            return self.net_scan(c)
        if t == "agent_update":
            return self.self_update(c)
        if t == "agent_service":
            return install_service()
        if t == "att_time":
            self.time_sync(c.get("dev"))
            return "ضُبطت ساعة الجهاز على وقت الوسيط " + datetime.now().strftime("%H:%M:%S")
        if t == "scale_sync":
            data = base64.b64decode(c["b64"]) if c.get("b64") else (("\ufeff" if c.get("enc") == "bom" else "") + (c.get("content") or "")).encode("utf-8")
            if c.get("mode") == "tcp":
                with socket.create_connection((c["ip"], int(c.get("port") or 9100)), timeout=15) as s:
                    s.sendall(data)
                return "sent %d bytes to %s" % (len(data), c["ip"])
            p = c.get("path")
            if not p:
                raise RuntimeError("no import path")
            os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
            tmp = p + ".tmp"
            open(tmp, "wb").write(data)
            os.replace(tmp, p)
            return "written %s (%d items)" % (p, c.get("n") or 0)
        if t == "att_test":
            d = self.dev(c["dev"])
            if d.get("brand") == "zkadms":
                s = self.state["sn"].get((d.get("sn") or "").strip())
                if not s:
                    raise RuntimeError("الجهاز لم يتصل بالوسيط بعد — تأكد من إعداد عنوان السيرفر في الجهاز")
                return "آخر اتصال من %s" % s["ip"]
            if d.get("brand") == "folder":
                if not os.path.isdir(d.get("path") or ""):
                    raise RuntimeError("المجلد غير موجود على جهاز الوسيط")
                return "المجلد موجود ✓"
            if d.get("ip"):
                with socket.create_connection((d["ip"], int(d.get("port") or {"zk": 4370, "hik": 80, "dahua": 80, "suprema": 443}.get(d.get("brand"), 80))), timeout=6):
                    pass
            U = []
            try:
                U = DRIVERS[d["brand"]](d, self).users()
            except NotImplementedError:
                pass
            return "متصل ✓ — %d مستخدم على الجهاز" % len(U)
        if t == "att_pull":
            d = self.dev(c["dev"])
            if d.get("brand") not in DRIVERS:
                return "أجهزة ADMS ترسل الحركات تلقائيًا فور حدوثها"
            if c.get("all"):
                self.state["last"].pop(d["_id"], None)
            self.status.pop(d["_id"], None)
            since_s = None if c.get("all") else self.state["last"].get(d["_id"])
            recs = DRIVERS[d["brand"]](d, self).pull(datetime.strptime(since_s, "%Y-%m-%d %H:%M:%S") if since_s else None)
            n = self.ingest(d, recs)
            if recs:
                self.state["last"][d["_id"]] = max(r[1] for r in recs).strftime("%Y-%m-%d %H:%M:%S")
                jsave(STATE_PATH, self.state)
            return "سُحبت %d حركة" % n
        if t in ("att_user", "att_enroll", "att_delete", "att_face_photo", "att_users", "att_copy"):
            d = self.dev(c["dev"])
            u = c.get("user") or {}
            if d.get("brand") == "zkadms":
                return self.adms_cmd(d, c)
            drv = DRIVERS[d["brand"]](d, self)
            if t == "att_user":
                drv.push_user(u)
                if c.get("empId"):
                    self.reg_update(c["empId"], d, pin=u.get("pin"))
                return "أُرسل الموظف للجهاز"
            if t == "att_delete":
                drv.delete_user(u.get("pin"))
                return "حُذف من الجهاز"
            if t == "att_enroll":
                r = drv.enroll(u.get("pin"), c.get("kind") or "finger", c.get("finger") or 0) or {}
                tp = []
                if c.get("kind", "finger") == "finger":
                    try:
                        tp = drv.get_templates(u.get("pin"))
                    except Exception:
                        tp = [r] if r.get("tmp") else []
                self.reg_update(c["empId"], d, fp=[int(c.get("finger") or 0)] if c.get("kind", "finger") == "finger" else None,
                                face=c.get("kind") == "face", tpls=tp, pin=u.get("pin"))
                n2 = self.spread_templates(d, c["empId"], u, [x for x in tp if x.get("tmp")]) if d.get("brand") in ("zk",) else 0
                return "تم التسجيل" + (" ونُسخت البصمة إلى %d جهاز آخر" % n2 if n2 else "")
            if t == "att_face_photo":
                drv.face_photo(u.get("pin"), c.get("photo") or "")
                self.reg_update(c["empId"], d, face=True, pin=u.get("pin"))
                return "أُضيف الوجه من الصورة"
            if t == "att_users":
                U = drv.users()
                pm = self.pin_map()
                self.erp.put("dev_users", d["_id"], {"dev": d["_id"], "at": int(time.time() * 1000), "users": [
                    {"pin": str(x.get("pin") or ""), "name": x.get("name") or "", "fp": len(x.get("fp") or []), "face": bool(x.get("face")), "card": x.get("card") or ""} for x in U][:5000]})
                for x in U:
                    e = pm.get(str(x.get("pin") or "").lstrip("0") or "0")
                    if e:
                        self.reg_update(e["_id"], d, fp=x.get("fp") or [], face=x.get("face"), pin=x.get("pin"))
                return json.dumps({"users": len(U), "matched": len([1 for x in U if pm.get(str(x.get('pin') or '').lstrip('0') or '0')])})
            if t == "att_copy":
                src = DRIVERS[self.dev(c["src"])["brand"]](self.dev(c["src"]), self) if c.get("src") else None
                tp = c.get("tpl") or (src.get_templates(u.get("pin")) if src else [])
                if not tp:
                    raise RuntimeError("لا توجد بصمات محفوظة لهذا الموظف")
                drv.put_templates(u, tp)
                self.reg_update(c["empId"], d, fp=[int(x["fid"]) for x in tp], pin=u.get("pin"))
                return "نُسخت %d بصمة" % len(tp)
        raise RuntimeError("أمر غير معروف: " + str(t))

    # ---- discovery of devices on the local network
    def net_scan(self, c):
        ip = local_ip()
        nets = [x.strip() for x in str(c.get("nets") or "").split(",") if x.strip()] or [".".join(ip.split(".")[:3])]
        ports = {4370: "zk", 37777: "dahua", 8000: "hik", 80: "http", 443: "https", 5001: "scale", 5002: "scale", 2000: "scale", 20304: "scale", 9100: "printer", 3001: "scale"}
        found = {}
        hosts = ["%s.%d" % (n, i) for n in nets for i in range(1, 255)]
        lockf = threading.Lock()

        def probe(h):
            for p in ports:
                try:
                    with socket.create_connection((h, p), timeout=0.35):
                        with lockf:
                            found.setdefault(h, []).append(p)
                except Exception:
                    pass
        th = []
        for h in hosts:
            t_ = threading.Thread(target=probe, args=(h,), daemon=True)
            th.append(t_)
            t_.start()
            if len([x for x in th if x.is_alive()]) > 96:
                time.sleep(0.05)
        for t_ in th:
            t_.join(3)
        res = []
        for h, P in sorted(found.items(), key=lambda x: [int(z) for z in x[0].split(".")]):
            P = sorted(P)
            kind, model, sn, info = "", "", "", ""
            if 4370 in P:
                kind = "zk"
                try:
                    ZK = need_pyzk()
                    z = ZK(h, port=4370, timeout=5, ommit_ping=True).connect()
                    try:
                        model = (z.get_device_name() or "").strip()
                        sn = (z.get_serialnumber() or "").strip()
                        info = "%s مستخدم" % len(z.get_users() or [])
                    finally:
                        z.disconnect()
                except Exception as e:
                    info = "يحتاج كلمة اتصال (Comm Key)" if "auth" in str(e).lower() else ""
            elif 37777 in P:
                kind = "dahua"
            elif 8000 in P or 80 in P or 443 in P:
                for sch, pp in (("http", 80), ("https", 443)):
                    if pp not in P:
                        continue
                    try:
                        http_open("%s://%s/ISAPI/System/deviceInfo" % (sch, h), timeout=3)
                        kind = "hik"
                    except urllib.error.HTTPError as e:
                        au = (e.headers.get("WWW-Authenticate") or "") + " " + (e.headers.get("Server") or "")
                        if e.code == 401 and ("Digest" in au or "DNVRS" in au or "App-webs" in au or "webserver" in au.lower()):
                            kind = "hik"
                    except Exception:
                        pass
                    if kind:
                        break
                if not kind and 8000 in P:
                    kind = "hik"
            elif any(p in P for p in (5001, 5002, 2000, 20304, 3001)):
                kind = "scale"
            elif 9100 in P:
                kind = "printer"
            res.append({"ip": h, "ports": P, "kind": kind, "model": model, "sn": sn, "info": info})
        self.erp.put("dev_scan", self.agent_id, {"agent": self.agent_id, "at": int(time.time() * 1000), "nets": nets, "found": res,
                                                 "adms": [{"sn": k, "ip": v.get("ip"), "at": v.get("at")} for k, v in self.state["sn"].items()]})
        return "عُثر على %d جهاز في %s" % (len(res), "، ".join(n + ".0/24" for n in nets))

    def self_update(self, c):
        url = c.get("url") or ""
        if not url.startswith("https://"):
            raise RuntimeError("bad url")
        with urllib.request.urlopen(url, timeout=60) as r:
            code = r.read()
        compile(code, "sho3eb-bridge.py", "exec")
        m = re.search(rb'VERSION = "([\d.]+)"', code)
        me = os.path.abspath(__file__)
        open(me + ".new", "wb").write(code)
        os.replace(me, me + ".bak")
        os.replace(me + ".new", me)
        log("updated to", m.group(1).decode() if m else "?", "— restarting")
        threading.Timer(3, lambda: os.execv(sys.executable, [sys.executable, me] + [a for a in sys.argv[1:] if not a.startswith("--pair")])).start()
        return "حُدّث إلى الإصدار %s — يعيد التشغيل" % (m.group(1).decode() if m else "")

    def adms_cmd(self, d, c):
        sn = (d.get("sn") or "").strip()
        u = c.get("user") or {}
        t = c.get("type")
        if t == "att_user":
            self.adms.add(sn, "DATA UPDATE USERINFO PIN=%s\tName=%s\tPri=0\tPasswd=\tCard=%s\tGrp=1\tTZ=0000000100000000\tVerify=0" % (u["pin"], (u.get("name") or "")[:24], u.get("card") or ""))
        elif t == "att_delete":
            self.adms.add(sn, "DATA DELETE USERINFO PIN=%s" % u["pin"])
        elif t == "att_enroll":
            if c.get("kind") == "face":
                self.adms.add(sn, "ENROLL_BIO TYPE=9\tPIN=%s\tRETRY=3\tOVERWRITE=1" % u["pin"])
            else:
                self.adms.add(sn, "ENROLL_FP PIN=%s\tFID=%s\tRETRY=3\tOVERWRITE=1" % (u["pin"], int(c.get("finger") or 0)))
        elif t == "att_copy":
            for tp in c.get("tpl") or []:
                tmp = tp.get("tmp") or ""
                self.adms.add(sn, "DATA UPDATE FINGERTMP PIN=%s\tFID=%s\tSize=%d\tValid=1\tTMP=%s" % (u["pin"], tp["fid"], len(tmp), tmp))
        elif t == "att_users":
            self.adms.add(sn, "DATA QUERY USERINFO")
            self.adms.add(sn, "DATA QUERY FINGERTMP")
        else:
            raise RuntimeError("غير مدعوم في وضع ADMS")
        return "أُرسل للجهاز — يُنفذ عند اتصاله التالي (خلال ثوانٍ)"

    # ---- heartbeat
    def beat(self):
        devs = {}
        for d in self.devs:
            s = dict(self.status.get(d["_id"], {}))
            if d.get("brand") == "zkadms":
                x = self.state["sn"].get((d.get("sn") or "").strip())
                s = {"ok": bool(x and time.time() * 1000 - x["at"] < 300000), "seen": x["at"] if x else 0, "ip": x["ip"] if x else ""}
            s.pop("t", None)
            devs[d["_id"]] = s
        self.erp.put("dev_agent", self.agent_id, {"name": self.cfg.get("name") or socket.gethostname(), "host": socket.gethostname(),
                                                  "ip": local_ip(), "ver": VERSION, "at": int(time.time() * 1000), "devs": devs,
                                                  "adms": self.cfg.get("adms_port") or 0, "unknownSN": [k for k in self.state["sn"] if not self.dev_by_sn(k)][:20]})

    def run(self):
        try:
            self._lock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._lock.bind(("127.0.0.1", 47121))
        except OSError:
            log("الوسيط يعمل بالفعل على هذا الجهاز")
            return
        self.erp.login() if not self.erp.token else None
        if int(self.cfg.get("adms_port") or 0):
            self.adms = ADMS(self, int(self.cfg["adms_port"]))
            self.adms.start()
        t_dev = 0
        poll = max(5, int(self.cfg.get("poll") or 15))
        log("bridge", self.cfg.get("name"), "running — agent id", self.agent_id)
        while True:
            try:
                if time.time() - t_dev > 120:
                    self.load_devs()
                    t_dev = time.time()
                self.run_cmds()
                self.pull_all()
                self.time_sync()
                self.beat()
            except Exception as e:
                log("loop error:", e)
                if os.environ.get("SHO3EB_DEBUG"):
                    traceback.print_exc()
            time.sleep(poll)


def local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


def setup():
    cfg = jload(CFG_PATH, {})
    print("Sho3eb ERP — إعداد وسيط الأجهزة المحلي")
    cfg["company"] = input("رمز الشركة (من رابط الدخول ?c=…) [%s]: " % cfg.get("company", "")).strip() or cfg.get("company", "")
    cfg["username"] = input("اسم مستخدم مخصص للوسيط [%s]: " % cfg.get("username", "")).strip() or cfg.get("username", "")
    pw = getpass.getpass("كلمة المرور (تُحفظ على هذا الجهاز فقط): ")
    if pw:
        cfg["password"] = pw
    cfg["name"] = input("اسم هذا الوسيط (مثال: فرع الرياض - الاستقبال) [%s]: " % cfg.get("name", socket.gethostname())).strip() or cfg.get("name", socket.gethostname())
    p = input("منفذ استقبال أجهزة ZKTeco بنظام ADMS/Push (0 لتعطيله) [%s]: " % cfg.get("adms_port", 8088)).strip()
    cfg["adms_port"] = int(p) if p else int(cfg.get("adms_port", 8088))
    cfg.pop("token", None)
    cfg.pop("server", None)
    jsave(CFG_PATH, cfg)
    ERP(cfg).login()
    print("✅ تم الربط. شغّل الآن:  python sho3eb-bridge.py")


def install_service():
    me = os.path.abspath(__file__)
    import subprocess
    if os.name == "nt":
        py = sys.executable
        pw = os.path.join(os.path.dirname(py), "pythonw.exe")
        exe = pw if os.path.exists(pw) else py
        r = subprocess.run(["schtasks", "/Create", "/F", "/SC", "ONLOGON", "/RL", "LIMITED", "/TN", "Sho3eb Bridge",
                            "/TR", '"%s" "%s"' % (exe, me)], capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("schtasks: " + (r.stderr or r.stdout).strip())
        subprocess.Popen([exe, me], creationflags=0x00000008 | 0x00000200) if "--service" in sys.argv or "--pair" in " ".join(sys.argv) else None
        return "سُجّل التشغيل التلقائي مع ويندوز (المهام المجدولة: Sho3eb Bridge)"
    unit = "[Unit]\nDescription=Sho3eb ERP device bridge\nAfter=network-online.target\n[Service]\nExecStart=%s %s\nWorkingDirectory=%s\nRestart=always\nRestartSec=10\n[Install]\nWantedBy=multi-user.target\n" % (sys.executable, me, os.path.dirname(me))
    if hasattr(os, "geteuid") and os.geteuid() == 0 and os.path.isdir("/etc/systemd/system"):
        open("/etc/systemd/system/sho3eb-bridge.service", "w").write(unit)
        subprocess.run(["systemctl", "daemon-reload"], capture_output=True)
        subprocess.run(["systemctl", "enable", "--now", "sho3eb-bridge"], capture_output=True)
        if subprocess.run(["systemctl", "is-active", "--quiet", "sho3eb-bridge"]).returncode == 0:
            return "سُجّلت خدمة systemd: sho3eb-bridge"
        if "--pair" in " ".join(sys.argv) or "--service" in sys.argv:
            subprocess.Popen([sys.executable, me], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return "سُجّلت خدمة systemd (تبدأ مع إعادة التشغيل) — والوسيط يعمل الآن في الخلفية"
    p = os.path.join(os.path.expanduser("~"), ".config", "autostart")
    os.makedirs(p, exist_ok=True)
    open(os.path.join(p, "sho3eb-bridge.desktop"), "w").write("[Desktop Entry]\nType=Application\nName=Sho3eb Bridge\nExec=%s %s\n" % (sys.executable, me))
    if "--pair" in " ".join(sys.argv) or "--service" in sys.argv:
        subprocess.Popen([sys.executable, me], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return "سُجّل التشغيل التلقائي عند الدخول (autostart)"


def pair(code):
    code = code.strip()
    if not code.startswith("SHB1-"):
        raise SystemExit("رمز الربط غير صحيح — انسخه كاملًا من «مركز ربط الأجهزة»")
    raw = code[5:].replace("-", "+").replace("_", "/")
    raw += "=" * (-len(raw) % 4)
    j = json.loads(base64.b64decode(raw).decode("utf-8"))
    cfg = jload(CFG_PATH, {})
    cfg.update({"company": j["c"], "company_id": j["i"], "username": j["u"], "password": j["p"], "name": j.get("n") or socket.gethostname(),
                "agent_id": j.get("a") or cfg.get("agent_id"), "adms_port": int(j.get("adms") or 8088), "poll": int(j.get("poll") or 15)})
    if j.get("s"):
        cfg["server"] = j["s"]
    cfg.pop("token", None)
    jsave(CFG_PATH, cfg)
    ERP(cfg).login()
    print("✅ تم ربط الوسيط «%s» بشركة %s" % (cfg["name"], cfg.get("company_name") or cfg["company"]))
    try:
        print("✅ " + install_service())
        print("   يعمل الوسيط الآن في الخلفية ويبدأ تلقائيًا مع تشغيل الجهاز. يمكنك إغلاق هذه النافذة.")
        return True
    except Exception as e:
        print("⚠️ لم يُسجَّل التشغيل التلقائي:", e, "— شغّله يدويًا: python sho3eb-bridge.py")
        return False


if __name__ == "__main__":
    if "--pair" in sys.argv:
        i = sys.argv.index("--pair")
        code = sys.argv[i + 1] if len(sys.argv) > i + 1 else input("الصق رمز الربط: ")
        if pair(code):
            sys.exit(0)
    if "--service" in sys.argv:
        print(install_service())
        sys.exit(0)
    if "--setup" in sys.argv or not os.path.exists(CFG_PATH):
        if not os.path.exists(CFG_PATH) and "--setup" not in sys.argv:
            c = input("الصق رمز الربط من «مركز ربط الأجهزة» (أو اضغط Enter للإعداد اليدوي): ").strip()
            if c:
                pair(c)
                sys.exit(0)
        setup()
        if "--setup" in sys.argv:
            sys.exit(0)
    if "--parse" in sys.argv:          # quick self-test of the file parser
        print(parse_lines(open(sys.argv[-1], encoding="utf-8-sig").read()))
        sys.exit(0)
    Bridge(jload(CFG_PATH, {})).run()
