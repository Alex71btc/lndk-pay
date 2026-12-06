"""Pure TXT parser regressions: no network or backend calls."""
import unittest
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from backend.bip353_records import PaymentRecordError, select_offer


def txt(*chunks):
    return dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.TXT,
                               ' '.join('"' + chunk + '"' for chunk in chunks))


class PaymentRecordTests(unittest.TestCase):
    def test_single_uri(self):
        self.assertEqual(select_offer([txt('bitcoin:?lno=lno1qqqq')]), 'lno1qqqq')

    def test_case_insensitive_scheme_and_uppercase_offer(self):
        self.assertEqual(select_offer([txt('BiTcOiN:?lno=LNO1QQQQ')]), 'lno1qqqq')

    def test_long_offer_split_inside_one_rr(self):
        offer = 'lno1' + 'qpzry9x8' * 220
        uri = 'bitcoin:?lno=' + offer
        self.assertEqual(select_offer([txt(*(uri[i:i+255] for i in range(0, len(uri), 255)))]), offer)

    def test_other_txt_records_ignored(self):
        self.assertEqual(select_offer([txt('v=spf1 -all'), txt('lno1zzzz'),
                                       txt('bitcoin:?lno=lno1qqqq')]), 'lno1qqqq')
        self.assertIsNone(select_offer([txt('lno1zzzz'), txt('not a payment')]))
        self.assertIsNone(select_offer([]))

    def test_unrelated_non_utf8_record_ignored(self):
        self.assertEqual(select_offer([txt(r'\255\254'), txt('bitcoin:?lno=lno1qqqq')]), 'lno1qqqq')

    def test_multiple_payment_records_rejected_regardless_of_order(self):
        for other in ('bitcoin:?lno=lno1zzzz', 'BITCOIN:?lno=', 'bitcoin:bc1qexample'):
            records = [txt('bitcoin:?lno=lno1qqqq'), txt(other)]
            for rrset in (records, list(reversed(records))):
                with self.subTest(other=other), self.assertRaises(PaymentRecordError) as raised:
                    select_offer(rrset)
                self.assertEqual(raised.exception.status_code, 409)

    def test_no_concatenation_across_rrs(self):
        with self.assertRaises(PaymentRecordError) as raised:
            select_offer([txt('bitcoin:?lno='), txt('lno1qqqq')])
        self.assertEqual(raised.exception.status_code, 422)

    def test_duplicate_lno_parameters_and_encoded_duplicate_rejected(self):
        for value in ('bitcoin:?lno=lno1qqqq&lno=lno1zzzz', 'bitcoin:?lno=lno1qqqq&%6cno=lno1zzzz'):
            with self.subTest(value=value), self.assertRaises(PaymentRecordError):
                select_offer([txt(value)])

    def test_invalid_or_unsupported_payment_uri(self):
        for value in ('bitcoin:lno1qqqq', 'bitcoin:?lno=', 'bitcoin:?lno=lno1QQqq',
                      'bitcoin:?lno=lno1oooo', 'bitcoin:?lno=lno1qqqq%20',
                      'bitcoin:?lno=lno1qqqq%ZZ', 'bitcoin:?lno=lno1qqqq#foo',
                      'bitcoin://example.com?lno=lno1qqqq', 'bitcoin:?lno=lno1qqqq&req-unknown=1',
                      'bitcoin:bc1qexample', 'bitcoin:?lno=lno1qqqq&broken'):
            with self.subTest(value=value), self.assertRaises(PaymentRecordError) as raised:
                select_offer([txt(value)])
            self.assertEqual(raised.exception.status_code, 422)

    def test_additional_optional_uri_parameters(self):
        self.assertEqual(select_offer([txt('bitcoin:?lno=lno1qqqq&label=Coffee%20shop')]), 'lno1qqqq')

    def test_invalid_rdata_not_stringified(self):
        with self.assertRaises(PaymentRecordError):
            select_offer(['bitcoin:?lno=lno1qqqq'])
