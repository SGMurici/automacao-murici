import os
import unittest
from unittest.mock import patch
from kappa_telemetry_api import _admob_margin_ratio, _admob_margin_summary

class AdMobMarginPolicyTests(unittest.TestCase):
    def test_default_margin_is_thirty_percent(self):
        with patch.dict(os.environ, {}, clear=True): self.assertEqual(str(_admob_margin_ratio()), '0.30')
    def test_estimated_revenue_split(self):
        env={'KAPPA_ADMOB_PLATFORM_MARGIN_RATIO':'0.30','KAPPA_ADMOB_REWARDED_REVENUE_BRL_PER_AD':'0.50','ADMOB_REWARDED_CREDIT_AMOUNT':'2'}
        with patch.dict(os.environ,env,clear=True): result=_admob_margin_summary(4)
        self.assertEqual(result['gross_revenue_brl_estimated'],'1.00')
        self.assertEqual(result['platform_margin_retained_brl_estimated'],'0.30')
        self.assertEqual(result['user_credit_value_brl_estimated'],'0.70')
        self.assertTrue(result['ad_revenue_is_estimate'])
    def test_invalid_ratio_uses_default(self):
        with patch.dict(os.environ,{'KAPPA_ADMOB_PLATFORM_MARGIN_RATIO':'1.5'},clear=True): self.assertEqual(str(_admob_margin_ratio()),'0.30')

if __name__ == '__main__': unittest.main()
