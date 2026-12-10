import json
import re
import subprocess
import unittest
from pathlib import Path

APP = Path(__file__).resolve().parents[1]


class WalletUiTests(unittest.TestCase):
    def test_historical_pending_retries_have_a_finite_budget(self):
        self.run_rc13_scenario('historical-retry-budget')

    def test_historical_intraday_reference_and_upgrade_labels(self):
        self.run_rc13_scenario('historical-intraday')

    def test_native_backend_status_invalidates_only_stale_balance_reads(self):
        self.run_rc13_scenario('status-recovery')

    def test_balance_recovery_manual_refresh_and_slow_price_never_restore_stale_amounts(self):
        self.run_rc13_scenario('balance-recovery')

    def test_rc13b_copy_targets_are_accessible_and_use_matching_toasts(self):
        self.run_rc13_scenario('receive-copy')

    def test_receive_offer_qrs_open_a_larger_view_and_keep_address_qrs_compact(self):
        self.run_rc13_scenario('receive-offer-qr')

    def test_rc13b_offer_creation_uses_existing_api_and_saved_history(self):
        self.run_rc13_scenario('receive-offer')

    def test_rc13b_alias_selection_and_creation_do_not_publish_dns(self):
        self.run_rc13_scenario('receive-alias')

    def test_rc13b_creation_ignores_duplicate_submits_and_changed_wallets(self):
        self.run_rc13_scenario('receive-creation-stale')

    def test_rc13_receive_methods_reuse_bound_invoice_and_onchain_functions(self):
        self.run_rc13_scenario('receive-methods')

    def test_rc13_receive_ignores_stale_and_unverified_owners(self):
        self.run_rc13_scenario('receive-stale')

    def test_receive_bolt12_shows_and_creates_only_bound_bip353_aliases(self):
        self.run_rc13_scenario('receive-bip353-alias')

    def test_receive_assigns_standard_address_inline_and_keeps_payment_backend(self):
        self.run_rc13_scenario('receive-standard-assignment')

    def test_rc13_combined_lightning_choice_never_submits_or_switches_wallets(self):
        self.run_rc13_scenario('combined-lightning')

    def test_rc13_onchain_fiat_follows_provider_and_marks_missing_history(self):
        self.run_rc13_scenario('onchain-fiat')

    def test_pay_fiat_preview_reuses_fresh_quote_without_requests(self):
        self.run_rc13_scenario('pay-fiat-preview')

    def test_fiat_currency_missing_stale_quotes_and_backend_changes(self):
        self.run_rc13_scenario('fiat-consistency')

    def run_rc13_scenario(self, scenario):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'),
                                 str(APP/'assets/wallet.js'), scenario],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_lightning_balance_shortcut_respects_viewport(self):
        html = (APP/'frontend/admin/index.html').read_text()
        self.assertIn('id="walletLightningShortcut"', html)
        self.assertIn('aria-controls="payForm"', html)

        source = (APP/'assets/wallet.js').read_text()
        start = source.index(
            "    const lightningShortcut=$('walletLightningShortcut');"
        )
        end = source.index(
            "    $('walletOnchainToggle').onclick=()=>{", start
        )
        handler = source[start:end]

        script = """
const assert = require('node:assert/strict');

function check(narrow, height, formHeight, reduced, expected, visual=true) {
    const calls = [];
    const button = {};
    const input = {
        value: 'existing-payment-target',
        focus: options => calls.push(['focus', options])
    };
    const form = {
        getBoundingClientRect: () => ({height: formHeight}),
        scrollIntoView: options => calls.push(['scroll', options]),
        submit: () => assert.fail('Unexpected payment submission'),
        requestSubmit: () => assert.fail('Unexpected payment submission')
    };
    const elements = {
        walletLightningShortcut: button,
        payOfferInput: input,
        payForm: form
    };
    const $ = id => elements[id];
    const window = {
        innerHeight: height,
        visualViewport: visual ? {height} : undefined,
        matchMedia: query => ({
            matches: query.includes('max-width') ? narrow : reduced
        })
    };
    const fetch = () => assert.fail('Unexpected network request');
""" + handler + """
    button.onclick();

    assert.deepEqual(calls, [
        ['focus', {preventScroll: true}],
        ['scroll', {
            block: expected,
            behavior: reduced ? 'auto' : 'smooth'
        }]
    ]);
    assert.equal(input.value, 'existing-payment-target');
}

check(false, 1000, 500, false, 'center');
check(true,   900, 500, false, 'start');
check(false,  400, 500, false, 'start');
check(false, 1000, 500, true,  'center');
check(true,   400, 500, true,  'start');
check(false,  400, 500, false, 'start', false);
"""
        result = subprocess.run(
            ['node', '-'], input=script,
            capture_output=True, text=True, timeout=10
        )
        self.assertEqual(result.returncode, 0,
                         result.stdout + result.stderr)

    def test_onchain_actions_are_collapsed_and_toggle_without_requests(self):
        html=(APP/'frontend/admin/index.html').read_text()
        self.assertIn('aria-expanded="false" aria-controls="walletOnchainActions"',html)
        self.assertIn('id="walletOnchainActions" hidden',html)
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'onchain-collapse'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_submitted_payment_links_to_its_activity_without_resending_or_switching_wallets(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'view-activity'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_backdrop_dismissal_cancels_prepared_inputs_and_keeps_inflight_sends_open(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'modal-dismiss'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_node_identity_copy_respects_backend_privacy_and_clipboard_errors(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'node-identity'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_companion_lnd_transaction_opens_independently_of_phoenix_selection(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'notification-lnd'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_node_signing_preserves_the_message_and_wallet_binding(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'sign-message'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_original_rbf_without_change_displays_exact_additional_costs(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'acceleration-rbf'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)
    def test_fee_increase_offers_fresh_priorities_and_preserves_manual_rates(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'acceleration-fees'],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_onchain_notifications_refresh_history_without_continuous_fast_polling(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'notification-refresh'],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_phoenix_withdrawals_are_identifiable_in_both_activity_views(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'withdrawals'],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_onchain_scanner_preserves_full_bip21_amount(self):
        html=(APP/'frontend/admin/index.html').read_text()
        function=html[html.index('      function applyScanResult('):html.index("      window.addEventListener('lightning:scan-lnurl'")]
        script='''
const assert=require('node:assert/strict');
const scannerModal={classList:{contains:()=>true}};
const scanTarget='onchain';
let scanned;
const window={dispatchEvent:event=>{scanned=event.detail.value}};
class CustomEvent{constructor(type,{detail}){this.type=type;this.detail=detail}}
const closeScanner=()=>{},normalizeScannedText=()=>{throw new Error('Lightning normalization must not strip BIP21 amounts')};
''' + function + '''
const uri='bitcoin:bc1qexample?amount=0.00123&label=Test&lightning=lnbcIgnored';
applyScanResult('  '+uri+'  ');
assert.equal(scanned,uri);
'''
        result=subprocess.run(['node','-'],input=script,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_general_scanner_routes_bitcoin_to_the_wallet_without_lightning_normalization(self):
        html=(APP/'frontend/admin/index.html').read_text()
        function=html[html.index('      function applyScanResult('):html.index("      window.addEventListener('lightning:scan-lnurl'")]
        script='''
const assert=require('node:assert/strict');
let scanTarget='pay',closed=0;
const scannerModal={classList:{contains:()=>true}};
const events=[];
const window={dispatchEvent:e=>events.push(e)};
class CustomEvent{constructor(type,{detail}){this.type=type;this.detail=detail}}
const closeScanner=()=>{closed++};
const normalizeScannedText=()=>{throw new Error('Bitcoin QR content must not be normalized as Lightning')};
''' + function + '''
const values=['bc1qh9w5lv067xkwv42y0clusdz4fm4af2ckcz3xwt','1BoatSLRHtKNngkdXEeobR76b53LETtpyT',
 'bitcoin:bc1qh9w5lv067xkwv42y0clusdz4fm4af2ckcz3xwt?amount=0.00001234&label=Test&lightning=lnbcIgnored'];
for(const value of values){applyScanResult('  '+value+'  ');assert.equal(events.at(-1).type,'wallet:open-onchain');assert.equal(events.at(-1).detail.value,value);}
scanTarget='decode';applyScanResult(values[0]);assert.equal(events.at(-1).type,'wallet:open-onchain');
assert.equal(closed,4);
'''
        result=subprocess.run(['node','-'],input=script,capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stderr)

    def test_scanned_onchain_targets_open_only_a_review_form(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'onchain-routing'],
                              capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_independent_onchain_activity_and_export(self):
        result = subprocess.run(
            ['node', str(APP/'tests/wallet_ui.cjs'),
             str(APP/'assets/wallet.js'), 'independent-activity'],
            capture_output=True, text=True, timeout=10
        )
        self.assertEqual(
            result.returncode, 0, result.stdout + result.stderr
        )

    def test_wallet_interactions_without_a_live_wallet(self):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'), str(APP/'assets/wallet.js')],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_saved_wallet_privacy_is_applied_before_balances_arrive(self):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'), str(APP/'assets/wallet.js'), 'privacy'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_deposits_follow_automatically_until_the_splice_completes(self):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'), str(APP/'assets/wallet.js'), 'deposits'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_unified_explorer_settings_and_opt_out_across_backends(self):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'), str(APP/'assets/wallet.js'), 'explorer'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_local_explorer_ca_import_and_removal(self):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'), str(APP/'assets/wallet.js'), 'certificate'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_certificate_guidance_is_visible_and_opens_setup_without_losing_privacy(self):
        result = subprocess.run(['node', str(APP/'tests/wallet_ui.cjs'), str(APP/'assets/wallet.js'), 'certificate-guidance'],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_receive_tap_to_copy_and_send_paste(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'clipboard'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_notification_details_do_not_change_the_active_payment_wallet(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'notification-detail'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_older_splice_navigation_uses_a_focused_activity_request(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'splice-detail'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_fee_increase_from_pending_history_requires_explicit_confirmation(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'acceleration'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_phoenix_acceleration_shows_channel_scope_and_unknown_fee_acknowledgment(self):
        result=subprocess.run(['node',str(APP/'tests/wallet_ui.cjs'),str(APP/'assets/wallet.js'),'acceleration-phoenix'],capture_output=True,text=True,timeout=10)
        self.assertEqual(result.returncode,0,result.stdout+result.stderr)

    def test_every_wallet_key_exists_in_all_languages(self):
        sources = '\n'.join((APP/path).read_text() for path in ('assets/wallet.js','backend/wallet.py','frontend/admin/index.html','backend/wallet_acceleration.py','backend/wallet_rbf.py'))
        keys = set(re.findall(r'wallet\.[a-z0-9_]+', sources)) - {'wallet.status_', 'wallet.js', 'wallet.css', 'wallet.unit', 'wallet.currency', 'wallet.provider', 'wallet.intent', 'wallet.request', 'wallet.privacy', 'wallet.bump_'}
        for language in ('en','de','es','fr','pl'):
            catalog = json.loads((APP/f'i18n/pay/{language}.json').read_text())
            self.assertFalse(keys - catalog.keys(), (language, keys - catalog.keys()))
