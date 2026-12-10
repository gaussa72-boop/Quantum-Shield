import unittest
from io import BytesIO
from cybershield_waf import CyberShieldWAF

class CyberShieldWAFTests(unittest.TestCase):
    def make_request(self, path="/", query="", method="GET"):
        called={}
        def app(environ,start_response):
            start_response("200 OK",[("Content-Type","text/plain")])
            return [b"ok"]
        middleware=CyberShieldWAF(app,enabled=True)
        env={"REQUEST_METHOD":method,"PATH_INFO":path,"QUERY_STRING":query,
             "CONTENT_LENGTH":"0","REMOTE_ADDR":"192.0.2.1","wsgi.url_scheme":"https",
             "wsgi.input":BytesIO(b"")}
        def start(status,headers,exc_info=None):
            called["status"]=status; called["headers"]=dict(headers)
        body=b"".join(middleware(env,start))
        return called,body
    def test_blocks_encoded_traversal(self):
        result,body=self.make_request("/%2e%2e/etc/passwd")
        self.assertTrue(result["status"].startswith("403"))
        self.assertIn(b"CS-PATH-TRAVERSAL",body)
    def test_blocks_high_confidence_sqli_signature(self):
        result,body=self.make_request("/", "q=1%20UNION%20SELECT%20password")
        self.assertTrue(result["status"].startswith("403"))
    def test_adds_security_headers(self):
        result,body=self.make_request("/")
        self.assertTrue(result["status"].startswith("200"))
        self.assertEqual(result["headers"]["X-Content-Type-Options"],"nosniff")
        self.assertIn("Strict-Transport-Security",result["headers"])
    def test_rejects_unsupported_method(self):
        result,body=self.make_request("/",method="TRACE")
        self.assertTrue(result["status"].startswith("403"))

if __name__=="__main__":
    unittest.main()
