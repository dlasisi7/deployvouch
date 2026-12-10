import json,base64,time,sys
from http.server import BaseHTTPRequestHandler,HTTPServer
def b64(d): return base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
T="00000000-0000-0000-0000-000000000001"
def tok():
    now=int(time.time())
    return b64({"alg":"none","typ":"JWT"})+"."+b64({"aud":"https://management.azure.com/","iss":f"https://sts.windows.net/{T}/","iat":now,"nbf":now,"exp":now+3600,"oid":"11111111-1111-1111-1111-111111111111","sub":"11111111-1111-1111-1111-111111111111","tid":T,"appid":"22222222-2222-2222-2222-222222222222","idtyp":"app"})+".sig"
class H(BaseHTTPRequestHandler):
    def do_GET(self):
        now=int(time.time())
        body=json.dumps({"access_token":tok(),"client_id":"22222222-2222-2222-2222-222222222222","expires_in":"3600","expires_on":str(now+3600),"ext_expires_in":"3600","not_before":str(now),"resource":"https://management.azure.com/","token_type":"Bearer"}).encode()
        self.send_response(200); self.send_header("Content-Type","application/json"); self.end_headers(); self.wfile.write(body)
        sys.stderr.write("REQ "+self.path+"\n")
    def log_message(self,*a): pass
HTTPServer(("127.0.0.1",8791),H).serve_forever()
