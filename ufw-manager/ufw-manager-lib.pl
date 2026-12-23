use strict;
use warnings;
use lib '..';
use WebminCore;
use IPC::Open2 qw(open2);
use JSON::PP ();
use Encode ();

our ($module_config_directory, $module_root_directory, $remote_user, %text, %in);
&init_config();
require './ufw-ui.pl';
sub serve_ufw_page {
    my ($page_type) = @_;
    my %access = &get_module_acl();
    my $method = $ENV{'REQUEST_METHOD'} // '';
    my %fields;
    &error($text{'ufw_err_method'}) unless $method eq 'GET' || $method eq 'POST';
    &error($text{'ufw_err_post'}) if $page_type eq 'change' && $method ne 'POST';
    if ($method eq 'POST') {
        my $length = $ENV{'CONTENT_LENGTH'} // '0';
        my $max_bytes = 1024 * 1024;  # Bulk reviews carry one field per selected rule.
        &error($text{'ufw_err_size'})
            unless $length =~ /\A[0-9]{1,7}\z/ && $length <= $max_bytes;
        local $ENV{'QUERY_STRING'} = $page_type eq 'change' ? '' : ($ENV{'QUERY_STRING'} // '');
        if (($ENV{'CONTENT_TYPE'} // '') =~ m{\Amultipart/form-data(?:;|$)}i) {
            %in = ();
            &ReadParseMime($max_bytes);
            %fields = %in;
        } else {
            &ReadParse(\%fields, 'POST');
        }
    } else {
        &ReadParse(\%fields, 'GET');
    }
    for my $key (keys %fields) {
        $fields{$key} = Encode::decode('UTF-8', $fields{$key}) unless utf8::is_utf8($fields{$key});
    }
    my $json = JSON::PP->new->ascii;
    my %messages = map {
        $_ => (utf8::is_utf8($text{$_}) ? $text{$_} : Encode::decode('UTF-8', $text{$_}))
    } grep { /^ufw_/ } keys %text;
    my $context = {
        messages => \%messages,
        page => $page_type, method => $method, fields => \%fields, user => $remote_user,
        manage => (($access{'manage'} // '') eq '1' ? 1 : 0),
        directory => $module_config_directory
    };
    my ($reader, $writer);
    my $pid = eval { open2($reader, $writer, '/usr/bin/python3', '-I',
        "$module_root_directory/manager.py") };
    &error($text{'ufw_err_start'}) unless $pid;
    print {$writer} $json->encode($context) or &error($text{'ufw_err_start'});
    close $writer or &error($text{'ufw_err_start'});
    my $reply = do { local $/; <$reader> };
    close $reader;
    waitpid($pid, 0);
    &error($text{'ufw_err_start'}) if $?;
    my $page = eval { $json->decode($reply) };
    &error($text{'ufw_err_start'}) unless ref($page) eq 'HASH';
    &webmin_log('ufw', undef, ufw_bytes($page->{'audit'})) if defined $page->{'audit'};
    &ui_print_header(undef, $text{'title'}, '');
    print ufw_render($page, $context->{manage}, \%fields);
    &ui_print_footer('/', 'Webmin');
}
1;
