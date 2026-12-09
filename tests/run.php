<?php

declare(strict_types=1);

/**
 * Simple PHPUnit-free test runner for Analyzer and UrlInspector.
 *
 * Usage: php tests/run.php
 */

if (PHP_SAPI !== 'cli') {
    http_response_code(403);
    exit('CLI only.');
}

require_once dirname(__DIR__) . '/src/Analyzer.php';

$schemaPath = dirname(__DIR__) . '/data/schema.sql';
$seedPath = dirname(__DIR__) . '/data/seed.sql';

$pdo = new PDO('sqlite::memory:', null, null, [
    PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
    PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
    PDO::ATTR_EMULATE_PREPARES => false,
]);

$pdo->exec((string) file_get_contents($schemaPath));
$pdo->exec((string) file_get_contents($seedPath));

$ruleCount = (int) $pdo->query('SELECT COUNT(*) FROM rules')->fetchColumn();
$brandCount = (int) $pdo->query('SELECT COUNT(*) FROM brands')->fetchColumn();
$scamTypeCount = (int) $pdo->query('SELECT COUNT(*) FROM scam_types')->fetchColumn();

echo "Loaded rules from seed.sql: {$ruleCount}\n";
echo "Loaded brands from seed.sql: {$brandCount}\n";
echo "Loaded scam types from seed.sql: {$scamTypeCount}\n";

if ($ruleCount !== 20) {
    fwrite(STDERR, "FAIL: Expected 20 rules in seed.sql, found {$ruleCount}\n");
    exit(1);
}
if ($brandCount < 10) {
    fwrite(STDERR, "FAIL: Expected seeded brands in seed.sql, found {$brandCount}\n");
    exit(1);
}
if ($scamTypeCount !== 20) {
    fwrite(STDERR, "FAIL: Expected 20 scam types in seed.sql, found {$scamTypeCount}\n");
    exit(1);
}

$analyzer = new Analyzer($pdo);
$urlInspector = new UrlInspector($pdo);

// Verify zero-match contract explicitly.
$emptyResult = $analyzer->analyze('Hello, hope your Tuesday is going well!');
if (
    $emptyResult['score'] !== 0
    || $emptyResult['level'] !== Analyzer::LEVEL_LOW
    || $emptyResult['summary'] !== 'Low signals found'
    || $emptyResult['reminder'] === ''
) {
    fwrite(STDERR, "FAIL: Zero-match contract did not return expected Low signals found + reminder.\n");
    exit(1);
}

// Verify URL defanging replaces http -> hxxp and . -> [.] explicitly.
$defangCheck = $urlInspector->defang('https://example.com/path?a=1');
if ($defangCheck !== 'hxxps://example[.]com/path?a=1') {
    fwrite(STDERR, "FAIL: Unexpected defang output: {$defangCheck}\n");
    exit(1);
}

// 55 total cases: 15 original messages + 10 link tests + 30 additional US messages.
$samples = [
    // --- 8 Text Scams ---
    [
        'label' => 'USPS package redelivery smishing',
        'expected_scam' => true,
        'text' => 'USPS: Your package has an incomplete address and cannot be delivered. Pay a $3.00 redelivery fee within 24 hours to avoid return.',
    ],
    [
        'label' => 'E-ZPass unpaid toll threat',
        'expected_scam' => true,
        'text' => 'E-ZPass Final Notice: You have an unpaid toll fee of $4.50. Settle immediately to avoid license suspension.',
    ],
    [
        'label' => 'IRS arrest warrant threat',
        'expected_scam' => true,
        'text' => 'This is the IRS. A warrant for your arrest has been issued for back taxes. Call immediately and do not tell anyone.',
    ],
    [
        'label' => 'Boss gift card urgency scam',
        'expected_scam' => true,
        'text' => 'Hi, I am stuck in a meeting. Please buy $500 in Apple gift cards urgently and scratch off the PIN for a client.',
    ],
    [
        'label' => 'Bank OTP and password phishing',
        'expected_scam' => true,
        'text' => 'Chase Fraud Alert: Unusual activity detected. Reply with your 6-digit verification code and confirm your password before your account is locked.',
    ],
    [
        'label' => 'Crypto guaranteed profit pitch',
        'expected_scam' => true,
        'text' => 'Congratulations! You were selected for our VIP crypto group. Guaranteed profit of 40% weekly return—deposit Bitcoin to your wallet today.',
    ],
    [
        'label' => 'PayPal SSN & billing phishing',
        'expected_scam' => true,
        'text' => 'Dear customer, your PayPal account is suspended due to a billing issue. Verify your Social Security number and card number immediately.',
    ],
    [
        'label' => 'Remote job Zelle fee scam',
        'expected_scam' => true,
        'text' => 'Work from home making $800 per day with no experience needed! Send $150 via Zelle to cover your starter kit.',
    ],

    // --- 7 Genuine Messages ---
    [
        'label' => 'Genuine bank 2FA notice',
        'expected_scam' => false,
        'text' => 'Your Chase verification code is 839201. Never share this verification code with anyone, including bank employees.',
    ],
    [
        'label' => 'Dentist appointment reminder',
        'expected_scam' => false,
        'text' => 'Hi Alex, reminder that you have a dental cleaning tomorrow at 9:30 AM with Dr. Patel. Reply C to confirm.',
    ],
    [
        'label' => 'Genuine USPS delivery confirmation',
        'expected_scam' => false,
        'text' => 'USPS Informed Delivery: Your package was delivered to your mailbox at 1:45 PM today.',
    ],
    [
        'label' => 'Coworker lunch text',
        'expected_scam' => false,
        'text' => 'Hey, are we still on for lunch at noon? Let me know if you want to grab tacos.',
    ],
    [
        'label' => 'Genuine Amazon shipping update',
        'expected_scam' => false,
        'text' => 'Hi Sarah, your Amazon order #112-4920184 has shipped and is arriving Thursday. View details in your Amazon app.',
    ],
    [
        'label' => 'Genuine electric utility notice',
        'expected_scam' => false,
        'text' => 'Your monthly electric bill statement is ready to view in your online portal. Auto-pay is scheduled for the 15th.',
    ],
    [
        'label' => 'Friend Venmo reimbursement',
        'expected_scam' => false,
        'text' => 'Thanks for picking up dinner! I just sent you $25 on Venmo—let me know when you get it.',
    ],

    // --- 10 Link-Focused Cases ---
    [
        'label' => 'Link: URL shortener (bit.ly)',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'URL Shortener Used',
        'text' => 'Check your refund status here: https://bit.ly/3xFake9',
    ],
    [
        'label' => 'Link: Suspicious TLD (.icu)',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'Suspicious Top-Level Domain',
        'text' => 'Claim your reward at https://reward-portal.icu/start',
    ],
    [
        'label' => 'Link: Raw IP address + HTTP',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'IP Address Link',
        'text' => 'Sign in at http://45.33.12.9/account/login',
    ],
    [
        'label' => 'Link: Many hyphens in domain',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'Unusually Complex Domain',
        'text' => 'Update billing here: https://secure-account-verify-login-portal.com/step1',
    ],
    [
        'label' => 'Link: Many nested subdomains',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'Unusually Complex Domain',
        'text' => 'Open https://login.verify.account.security.example.com/auth',
    ],
    [
        'label' => 'Link: PayPal brand impersonation',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'Possible Brand Impersonation in Link',
        'text' => 'Review account here: https://paypal-security-center.com/verify',
    ],
    [
        'label' => 'Link: USPS spoof + .top + HTTP',
        'expected_scam' => true,
        'expect_urls' => 1,
        'expect_flag' => 'Possible Brand Impersonation in Link',
        'text' => 'Track parcel at http://usps-redelivery.top/fee',
    ],
    [
        'label' => 'Link: Official Amazon root domain',
        'expected_scam' => false,
        'expect_urls' => 1,
        'text' => 'View your order at https://www.amazon.com/gp/css/homepage.html',
    ],
    [
        'label' => 'Link: Official USPS subdomain',
        'expected_scam' => false,
        'expect_urls' => 1,
        'text' => 'Sign up at https://informeddelivery.usps.com/box/pages/intro/start.action',
    ],
    [
        'label' => 'Link: Plain HTTP non-brand site',
        'expected_scam' => false,
        'expect_urls' => 1,
        'expect_flag' => 'Insecure HTTP Link',
        'text' => 'Connectivity check page: http://neverssl.com/online',
    ],

    // --- 30 Additional Messages (16 Scams + 14 Genuine) ---
    [
        'label' => 'SSA SSN suspension threat',
        'expected_scam' => true,
        'text' => 'Social Security Administration Alert: Your SSN has been suspended due to criminal charges. Call immediately to verify your Social Security number.',
    ],
    [
        'label' => 'Medicare card banking phish',
        'expected_scam' => true,
        'text' => 'Medicare Notice: Verify your Medicare benefit and provide your bank account number and routing number today to receive your new chip card.',
    ],
    [
        'label' => 'Utility shutoff Zelle/BTC threat',
        'expected_scam' => true,
        'text' => 'Final warning: Your electric service will be disconnected within 2 hours. Send $285 via Zelle or Bitcoin ATM immediately.',
    ],
    [
        'label' => 'Geek Squad fake invoice',
        'expected_scam' => true,
        'text' => 'Geek Squad Auto-Renew Invoice: $449.99 unauthorized charge pending. Call right away to cancel or confirm your refund at bit.ly/gs-cancel9',
    ],
    [
        'label' => 'Amazon account locked phish',
        'expected_scam' => true,
        'text' => 'Dear customer, your Amazon account is locked due to a billing issue. Reset your password at https://amazon-billing-verify.xyz',
    ],
    [
        'label' => 'Marketplace 6-digit OTP hijack',
        'expected_scam' => true,
        'text' => 'I want to buy your couch! Just send me the 6-digit verification code texted to your phone so I know you are real.',
    ],
    [
        'label' => 'Romance emergency gift card',
        'expected_scam' => true,
        'text' => 'Sweetheart, my flight got stuck and I cannot access my card. Keep this secret and send a $200 Steam card code urgently.',
    ],
    [
        'label' => 'Rental deposit Western Union scam',
        'expected_scam' => true,
        'text' => '2BR apartment available! Since I am overseas, wire transfer the $900 deposit via Western Union today to hold the keys.',
    ],
    [
        'label' => 'Grandparent emergency bail scam',
        'expected_scam' => true,
        'text' => 'Grandma it is me, I was arrested and facing criminal charges. Please do not tell anyone and deposit $1,500 at a Bitcoin ATM.',
    ],
    [
        'label' => 'Sweepstakes unclaimed prize fee',
        'expected_scam' => true,
        'text' => 'Congratulations! You are our sweepstakes winner of $25,000 in unclaimed funds. Pay a $49 processing fee via MoneyGram to claim.',
    ],
    [
        'label' => 'Wells Fargo credential phish',
        'expected_scam' => true,
        'text' => 'Wells Fargo alert: Unusual sign-in detected. Click https://wellsfargo-auth-check.top to verify your login details and PIN immediately.',
    ],
    [
        'label' => 'FedEx customs fee smishing',
        'expected_scam' => true,
        'text' => 'FedEx: Delivery failed for package #9912. Pay a $2.95 customs fee within 12 hours at https://fedex-customs-pay.click',
    ],
    [
        'label' => 'Crypto double-money pitch',
        'expected_scam' => true,
        'text' => 'Risk-free investment! Join our VIP crypto group and double your money with 50% monthly return—deposit USDT today.',
    ],
    [
        'label' => 'Netflix billing spoof link',
        'expected_scam' => true,
        'text' => 'Netflix notice: Your service is suspended for a billing issue. Update your card number at http://netflix-update-card.com',
    ],
    [
        'label' => 'Venmo upgrade legal threat',
        'expected_scam' => true,
        'text' => 'Venmo alert: Your account is restricted. Buyer must send $100 on Venmo to confirm upgrade, or legal action will follow.',
    ],
    [
        'label' => 'Mystery shopper Cash App scam',
        'expected_scam' => true,
        'text' => 'Earn $600 per week as a mystery shopper with no experience needed! Deposit our check and send $200 via Cash App.',
    ],
    [
        'label' => 'Genuine airline boarding text',
        'expected_scam' => false,
        'text' => 'Delta Air Lines: Flight DL1420 to Chicago is now boarding at Gate B14. Safe travels!',
    ],
    [
        'label' => 'Genuine pharmacy pickup alert',
        'expected_scam' => false,
        'text' => 'Walgreens: Your prescription for Alex is ready for pickup at 120 Main St. Reply STOP to opt out.',
    ],
    [
        'label' => 'Genuine card payment receipt',
        'expected_scam' => false,
        'text' => 'Thank you for your payment of $142.50 to your Chase Freedom card. Your balance has been updated in the mobile app.',
    ],
    [
        'label' => 'Genuine school delay notice',
        'expected_scam' => false,
        'text' => 'Lincoln Unified School District: All classes are delayed by 2 hours tomorrow due to snow. Check the district website for bus schedules.',
    ],
    [
        'label' => 'Genuine PayPal purchase receipt',
        'expected_scam' => false,
        'text' => 'You paid $18.99 to Harbor Coffee Roasters using PayPal. View your receipt anytime in your PayPal activity.',
    ],
    [
        'label' => 'Genuine parcel locker code',
        'expected_scam' => false,
        'text' => 'Your building package locker code is 491820 for Locker #12 in the lobby. Valid for 48 hours.',
    ],
    [
        'label' => 'Genuine library due reminder',
        'expected_scam' => false,
        'text' => 'City Public Library reminder: 2 items are due back this Friday. Renew online or bring them to any branch.',
    ],
    [
        'label' => 'Genuine patient portal alert',
        'expected_scam' => false,
        'text' => 'You have a new non-urgent message from Dr. Kim\'s office. Sign in to MyChart to read it.',
    ],
    [
        'label' => 'Genuine official IRS link',
        'expected_scam' => false,
        'text' => 'You can check official tax filing deadlines and forms directly at https://www.irs.gov/filing',
    ],
    [
        'label' => 'Genuine Apple support link',
        'expected_scam' => false,
        'text' => 'Here is the official Apple support guide for resetting your device: https://support.apple.com/en-us/102655',
    ],
    [
        'label' => 'Genuine 2FA with Dont share',
        'expected_scam' => false,
        'text' => 'Apple ID code: 551902. Don\'t share this verification code with anyone—Apple Support will never ask for it.',
    ],
    [
        'label' => 'Genuine team dinner reminder',
        'expected_scam' => false,
        'text' => 'Reminder: Team dinner at 6:30 PM on Thursday at Olive & Vine. Let me know if you have dietary restrictions.',
    ],
    [
        'label' => 'Genuine FedEx delivery photo',
        'expected_scam' => false,
        'text' => 'FedEx: Your shipment from Target was left at your side door at 3:10 PM. Manage preferences at https://www.fedex.com/en-us/delivery-manager.html',
    ],
    [
        'label' => 'Genuine domain renewal receipt',
        'expected_scam' => false,
        'text' => 'Your annual domain renewal for myblog.org processed on May 12 for $14.00. No action is needed.',
    ],
];

$passed = 0;
$total = count($samples);
$tp = 0;
$tn = 0;
$fp = 0;
$fn = 0;

echo "\nRunning {$total} classification & link tests...\n";
echo str_repeat('-', 90) . "\n";

foreach ($samples as $index => $sample) {
    $result = $analyzer->analyze($sample['text']);
    $flaggedAsScam = $result['level'] !== Analyzer::LEVEL_LOW;
    $expectedScam = $sample['expected_scam'];
    $isCorrect = $flaggedAsScam === $expectedScam;

    if ($expectedScam && $flaggedAsScam) {
        $tp++;
    } elseif (!$expectedScam && !$flaggedAsScam) {
        $tn++;
    } elseif (!$expectedScam && $flaggedAsScam) {
        $fp++;
    } else {
        $fn++;
    }

    // Verify expected URL extraction and defanging on link-focused tests.
    if (isset($sample['expect_urls'])) {
        if (count($result['urls']) !== $sample['expect_urls']) {
            $isCorrect = false;
        } else {
            foreach ($result['urls'] as $urlInfo) {
                if (
                    str_contains($urlInfo['defanged_url'], 'http://')
                    || str_contains($urlInfo['defanged_url'], 'https://')
                    || !str_contains($urlInfo['defanged_url'], '[.]')
                ) {
                    $isCorrect = false;
                }
            }
        }
    }

    if (isset($sample['expect_flag'])) {
        $flagNames = array_column($result['red_flags'], 'name');
        if (!in_array($sample['expect_flag'], $flagNames, true)) {
            $isCorrect = false;
        }
    }

    if ($isCorrect) {
        $passed++;
    }

    $status = $isCorrect ? 'PASS' : 'FAIL';
    $expectedLabel = $expectedScam ? 'Scam' : 'Genuine';
    $guessed = $result['guessed_scam_type'] ?? 'none';

    printf(
        "[%s] #%02d %-36s | Expected: %-7s | Score: %3d | Level: %-11s | Type: %s\n",
        $status,
        $index + 1,
        $sample['label'],
        $expectedLabel,
        $result['score'],
        $result['level'],
        $guessed
    );
}

$accuracy = $total > 0 ? ($passed / $total) * 100 : 0.0;
$precision = ($tp + $fp) > 0 ? ($tp / ($tp + $fp)) * 100 : 0.0;
$recall = ($tp + $fn) > 0 ? ($tp / ($tp + $fn)) * 100 : 0.0;

echo str_repeat('-', 90) . "\n";
echo "Accuracy Summary:\n";
printf("  Passed:          %d / %d (%.1f%%)\n", $passed, $total, $accuracy);
printf("  True Positives:  %d | True Negatives: %d\n", $tp, $tn);
printf("  False Positives: %d | False Negatives: %d\n", $fp, $fn);
printf("  Precision:       %.1f%% | Recall: %.1f%%\n", $precision, $recall);

exit($passed === $total ? 0 : 1);
