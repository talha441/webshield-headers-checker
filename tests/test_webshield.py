import unittest,sys,os
sys.path.insert(0,os.path.dirname(os.path.dirname(__file__)))
from webshield import grade_headers
class T(unittest.TestCase):
    def test_none(self): self.assertEqual(grade_headers({})['grade'],'F')
    def test_all(self):
        h={k:'x' for k in ['Content-Security-Policy','Strict-Transport-Security','X-Frame-Options','X-Content-Type-Options','Referrer-Policy','Permissions-Policy']}
        self.assertEqual(grade_headers(h)['score'],100)
if __name__=='__main__': unittest.main()
