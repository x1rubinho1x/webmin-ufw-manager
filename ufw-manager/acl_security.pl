sub acl_security_form {
    my ($access) = @_;
    my %labels = &load_language('ufw-manager');
    print &ui_table_row($labels{'ufw_acl'},
        &ui_yesno_radio('manage', $access->{'manage'}));
}

sub acl_security_save {
    my ($access, $inputs) = @_;
    $access->{'manage'} = ($inputs->{'manage'} // '') eq '1' ? 1 : 0;
}
1;
