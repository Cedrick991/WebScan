#!/usr/bin/env perl
use strict;
use warnings;
use LWP::UserAgent;

# =========================
# CONFIG
# =========================
my $report_dir = "$ENV{HOME}/HCO_Reports";
mkdir $report_dir unless -d $report_dir;

# =========================
# CORE REQUEST
# =========================
sub fetch {
    my ($url) = @_;

    my $ua = LWP::UserAgent->new(
        timeout => 10,
        agent   => "HCO-Auditor/3.0"
    );

    my $res = $ua->get($url);

    return {
        code    => $res->code,
        headers => $res->headers,
        body    => $res->decoded_content || ""
    };
}

# =========================
# SECURITY CHECKS
# =========================

sub check_headers {
    my ($h) = @_;

    my @issues;
    my $score = 100;

    my %required = (
        "content-security-policy"     => 15,
        "x-frame-options"             => 10,
        "x-content-type-options"      => 10,
        "strict-transport-security"   => 15,
        "referrer-policy"             => 5
    );

    foreach my $key (keys %required) {
        if (!$h->header($key)) {
            push @issues, "Missing header: $key";
            $score -= $required{$key};
        }
    }

    if ($h->header("server")) {
        push @issues, "Server header exposed: " . $h->header("server");
        $score -= 5;
    }

    return ($score, \@issues);
}

sub check_cookies {
    my ($h) = @_;

    my @issues;

    my @cookies = $h->header("Set-Cookie");
    return (100, ["No cookies detected"]) if !@cookies;

    foreach my $c (@cookies) {
        push @issues, "Cookie missing HttpOnly" if $c !~ /httponly/i;
        push @issues, "Cookie missing Secure"   if $c !~ /secure/i;
        push @issues, "Cookie missing SameSite"  if $c !~ /samesite/i;
    }

    my $score = 100 - (@issues * 10);
    $score = 0 if $score < 0;

    return ($score, \@issues);
}

sub check_sensitive_paths {
    my ($base) = @_;

    my @paths = (
        ".env",
        ".git/",
        "backup.zip",
        "config.json",
        "admin",
        "login"
    );

    my $ua = LWP::UserAgent->new(timeout => 5);
    my @found;

    foreach my $p (@paths) {
        my $url = "$base/$p";
        my $r = $ua->get($url);

        if ($r->code == 200) {
            push @found, "Exposed path: $url";
        }
    }

    return @found;
}

sub check_html {
    my ($html) = @_;

    my @issues;

    if ($html =~ /<form.*password/i) {
        push @issues, "Login form detected (check HTTPS + CSRF protection)";
    }

    if ($html =~ /<script.*src=.*http:/i) {
        push @issues, "Mixed content (HTTP scripts on HTTPS site)";
    }

    if ($html =~ /eval\(/i) {
        push @issues, "Dangerous JS function detected: eval()";
    }

    return @issues;
}

# =========================
# MAIN SCAN
# =========================

sub run_scan {
    print "Enter target (https://example.com): ";
    my $target = <STDIN>;
    chomp $target;

    print "\n[+] Scanning $target ...\n";

    my $data = fetch($target);

    my ($header_score, $header_issues) = check_headers($data->{headers});
    my ($cookie_score, $cookie_issues) = check_cookies($data->{headers});
    my @paths = check_sensitive_paths($target);
    my @html_issues = check_html($data->{body});

    my $final_score = int(($header_score + $cookie_score) / 2);

    # =========================
    # REPORT
    # =========================
    my $report = "";
    $report .= "HCO SECURITY AUDITOR v3\n";
    $report .= "Target: $target\n\n";

    $report .= "=== SECURITY SCORE ===\n";
    $report .= "Score: $final_score / 100\n\n";

    $report .= "=== HEADER ISSUES ===\n";
    $report .= join("\n", @$header_issues) . "\n\n";

    $report .= "=== COOKIE ISSUES ===\n";
    $report .= join("\n", @$cookie_issues) . "\n\n";

    $report .= "=== SENSITIVE PATHS ===\n";
    $report .= join("\n", @paths) . "\n\n";

    $report .= "=== HTML ISSUES ===\n";
    $report .= join("\n", @html_issues) . "\n\n";

    my $file = "$report_dir/audit_" . time() . ".txt";
    open(my $fh, ">", $file);
    print $fh $report;
    close($fh);

    print "\n[+] Scan complete\n";
    print "[+] Score: $final_score / 100\n";
    print "[+] Report saved: $file\n";
}

# =========================
# MENU
# =========================

sub menu {
    print "\n===========================\n";
    print " HCO SECURITY AUDITOR v3\n";
    print "===========================\n";
    print "[1] Run Full Audit\n";
    print "[2] Exit\n\n";

    print "Select: ";
    my $opt = <STDIN>;
    chomp $opt;

    if ($opt == 1) {
        run_scan();
        print "\nPress Enter...";
        <STDIN>;
        menu();
    } else {
        exit;
    }
}

menu();
