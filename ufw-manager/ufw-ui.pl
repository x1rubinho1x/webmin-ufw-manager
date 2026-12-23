use strict;
use warnings;

our (%text, $module_root_directory);

# Webmin writes HTML as bytes. JSON::PP decodes non-ASCII strings to characters.
sub ufw_bytes {
    my ($value) = @_;
    return '' unless defined $value;
    return utf8::is_utf8($value) ? Encode::encode('UTF-8', $value) : $value;
}

sub ufw_escape {
    my ($value) = @_;
    my $escaped = &html_escape(ufw_bytes($value));
    $escaped =~ s/"/&quot;/g;
    return $escaped;
}

sub ufw_text {
    my ($key, @args) = @_;
    return &text("ufw_$key", map { ufw_bytes($_) } @args);
}

sub ufw_link {
    return '<a href="index.cgi">'.ufw_escape(ufw_text($_[0])).'</a>';
}

sub ufw_choice {
    my ($name, $value, @choices) = @_;
    my @options = map { [$_, ufw_escape(ufw_text($_ || 'all'))] } @choices;
    return &ui_select($name, $value, \@options);
}

sub ufw_port {
    my ($name, $value, $required) = @_;
    my $tags = 'inputmode="numeric" pattern="[0-9]{1,5}"';
    $tags .= ' required placeholder="10000"' if $required;
    return &ui_textbox($name, ufw_bytes($value), 6, 0, 5, $tags);
}

sub ufw_field {
    my ($key, $control) = @_;
    return '<label>'.ufw_escape(ufw_text($key)).' '.$control.'</label>';
}

sub ufw_filters {
    my ($fields) = @_;
    return join(' ', &ui_form_start('index.cgi', 'get'),
        ufw_field('search', &ui_textbox('q', ufw_bytes($fields->{q}), 22)),
        ufw_field('port', ufw_port('f_port', $fields->{f_port}, 0)),
        ufw_field('source_filter', &ui_textbox('f_src', ufw_bytes($fields->{f_src}), 18)),
        ufw_field('protocol', ufw_choice('f_proto', $fields->{f_proto} // '', '', 'tcp', 'udp')),
        &ui_submit(ufw_text('filter')), ufw_link('clear'), &ui_form_end(undef, undef, 1));
}

sub ufw_review_start {
    my ($change, $tags) = @_;
    return &ui_form_start('change.cgi', 'post', undef, $tags).
           &ui_hidden('step', 'review').&ui_hidden('change', $change);
}

sub ufw_settings {
    my ($inactive) = @_;
    my $state = $inactive ? 'enable' : 'disable';
    my $html = ufw_review_start('add').&ui_table_start(ufw_text('add'), undef, 2);
    my @fields = (
        ['action', ufw_choice('policy', 'allow', qw(allow deny reject limit))],
        ['protocol', ufw_choice('protocol', 'tcp', qw(tcp udp))],
        ['port', ufw_port('port', '', 1)],
        ['source', &ui_textbox('source', '', 24, 0, undef, 'required placeholder="192.168.1.50"')],
        ['comment', &ui_textbox('comment', '', 28, 0, 255)]
    );
    for my $field (@fields) {
        $html .= &ui_table_row(ufw_text($field->[0]), $field->[1]);
    }
    $html .= &ui_table_end().&ui_form_end([[undef, ufw_text('review_add')]]);
    $html .= ufw_review_start('default').&ui_table_start(ufw_text('default'), undef, 2).
        &ui_table_row(ufw_text('direction'), ufw_choice('direction', 'incoming', qw(incoming outgoing))).
        &ui_table_row(ufw_text('policy'), ufw_choice('policy', 'deny', qw(deny allow reject))).
        &ui_table_end().&ui_form_end([[undef, ufw_text('review_default')]]);
    return $html.&ui_subheading(ufw_text('state')).ufw_review_start($state).
           &ui_form_end([[undef, ufw_text("review_$state")]]);
}

sub ufw_services {
    my ($services) = @_;
    my $list = join('<br>', map { ufw_escape($_) } @$services);
    return $list if @$services <= 4;
    return '<details><summary>'.ufw_escape(ufw_text('service_count', scalar @$services)).
           '</summary>'.$list.'</details>';
}

sub ufw_overlap {
    my ($peers) = @_;
    return ufw_escape(ufw_text('comparison_outside')) unless defined $peers;
    return ufw_escape(ufw_text('no_match')) unless @$peers;
    my $title = ufw_text(scalar(@$peers) == 1 ? 'one_overlap' : 'many_overlaps', scalar @$peers);
    return '<details><summary>'.ufw_escape($title).'</summary><ul>'.
        join('', map { '<li>'.ufw_escape($_->[0]).'<br><code>'.ufw_escape($_->[1]).'</code></li>' } @$peers).
        '</ul></details>';
}

sub ufw_bulk_toolbar {
    return ufw_review_start('delete_selected', 'id="ufw-bulk-delete" autocomplete="off"').
        '<span data-select-group hidden>'.&ui_checkbox('select_visible', 1, ufw_text('select_all'), 0,
        'data-select-visible').'</span> <span aria-live="polite" data-selection-count="'.
        ufw_escape($text{'ufw_selected'}).'"></span> '.
        &ui_submit(ufw_text('review_selected')).&ui_form_end(undef, undef, 1);
}

sub ufw_rule_row {
    my ($row, $manage) = @_;
    my $key = $row->{key};
    my $rule = '<code>'.ufw_escape($row->{rule}).'</code>';
    if ($manage && $row->{selectable}) {
        my $tags = 'form="ufw-bulk-delete" autocomplete="off" aria-label="'.
                   ufw_escape(ufw_text('select', $row->{rule})).'"';
        $rule = &ui_checkbox("sel_$key", 1, $rule, 0, $tags);
    }
    my $actions = '';
    if (length($row->{comment})) {
        $actions = '<div class="ufw-rule-comment">'.ufw_escape($row->{comment}).'</div>';
    }
    if ($manage && defined $key) {
        $actions .= '<details><summary>'.ufw_escape(ufw_text('edit')).'</summary>'.
            ufw_review_start('comment').&ui_hidden('rule', $key).
            ufw_field('comment', &ui_textbox('comment', ufw_bytes($row->{comment}), 22, 0, 255)).
            ' '.&ui_submit(ufw_text('review_comment')).&ui_form_end(undef, undef, 1).'</details>'.
            ufw_review_start('delete').&ui_hidden('rule', $key).&ui_submit(ufw_text('review_delete')).
            &ui_form_end(undef, undef, 1);
    }
    my @cells = ($rule, ufw_services($row->{services}) || '&mdash;',
                 join('<br>', map { ufw_escape($_) } @{$row->{listeners}}),
                 ufw_overlap($row->{overlap}), $actions);
    return '<tr>'.join('', map { "<td>$_</td>" } @cells).'</tr>';
}

# A colgroup and stable header keys are required by the saved-width controls.
sub ufw_rules_table {
    my ($rows, $manage) = @_;
    my @cols = (['rule','rule'], ['service','service'], ['listeners','listeners'], ['overlap','overlap'],
                $manage ? ['action','actions'] : ['comment','comment']);
    my $html = '<ufw-rule-selection>';
    $html .= ufw_bulk_toolbar() if $manage && @$rows;
    $html .= '<ufw-rules-layout data-resize-tip="'.ufw_escape(ufw_text('resize_tip')).'">'.
             '<span class="ufw-rules-reset" hidden>'.&ui_button(ufw_text('reset')).'</span>'.
             '<div class="ufw-rules-scroll"><table id="ufw-saved-rules" class="table table-condensed">'.
             '<colgroup>'.('<col>' x scalar @cols).'</colgroup><thead><tr>';
    for my $col (@cols) {
        my $label = ufw_text($col->[1]);
        $html .= '<th scope="col" data-column="'.$col->[0].'" data-resize-label="'.
                 ufw_escape(ufw_text('resize', $label)).'">'.ufw_escape($label).'</th>';
    }
    $html .= '</tr></thead><tbody>'.join('', map { ufw_rule_row($_, $manage) } @$rows).
             '</tbody></table></div></ufw-rules-layout></ufw-rule-selection>';
    # Inline packaged assets also work on an Authentic Theme AJAX navigation.
    for my $asset (['style','columns.css'], ['script','columns.js'], ($manage ? (['script','selection.js']) : ())) {
        my ($tag, $file) = @$asset;
        open(my $fh, '<', "$module_root_directory/$file") or die $!;
        local $/;
        my $body = <$fh>;
        close($fh);
        $html .= "<$tag>$body</$tag>";
    }
    return $html;
}

sub ufw_dashboard {
    my ($p, $manage, $fields) = @_;
    my $html = &ui_subheading(ufw_text('status')).'<pre>'.ufw_escape($p->{status}).'</pre>'.
               &ui_subheading(ufw_text('rules'));
    if (length($p->{socket_error})) {
        $html .= '<p>'.ufw_escape($p->{socket_error}).'. '.ufw_escape(ufw_text('ss_hint')).'</p>';
    }
    if ($p->{total}) {
        $html .= ufw_filters($fields).'<p>'.ufw_escape(ufw_text('scope_note')).'</p><p>'.
                 ufw_escape(ufw_text('visible', scalar @{$p->{rows}}, $p->{total})).'</p>'.
                 ufw_rules_table($p->{rows}, $manage);
    } else {
        $html .= '<pre>'.ufw_escape($p->{empty_report} || ufw_text('no_rules')).'</pre>';
    }
    if (@{$p->{listeners}}) {
        $html .= '<details><summary>'.ufw_escape(ufw_text('all_listeners')).'</summary><ul>'.
                 join('', map { '<li>'.ufw_escape($_).'</li>' } @{$p->{listeners}}).'</ul></details>';
    }
    return $html.($manage ? ufw_settings($p->{inactive}) : '');
}

sub ufw_render {
    my ($p, $manage, $fields) = @_;
    my $view = $p->{view};
    return ufw_dashboard($p, $manage, $fields) if $view eq 'dashboard';
    return '<p role="alert">'.ufw_escape($p->{error}).'</p>'.ufw_link('back') if $view eq 'error';
    if ($view eq 'result') {
        return &ui_subheading(ufw_text('result')).'<pre>'.ufw_escape($p->{output}).'</pre>'.ufw_link('view');
    }
    if ($view eq 'batch_result') {
        my $html = &ui_subheading(ufw_escape($p->{heading}));
        $html .= '<p role="alert">'.ufw_escape($p->{stopped}).'</p>' if length $p->{stopped};
        return $html.'<ol>'.join('', map { '<li>'.ufw_escape($_->[0]).': <code>'.ufw_escape($_->[1]).'</code></li>' }
                                        @{$p->{results}}).'</ol>'.ufw_link('view');
    }
    my ($html, $button);
    if ($view eq 'batch_review') {
        my $n = scalar @{$p->{commands}};
        my $number = $n == 1 ? 'one' : 'many';
        $html = &ui_subheading(ufw_text($number.'_review', $n)).'<ol>'.
                join('', map { '<li><code>'.ufw_escape($_).'</code></li>' } @{$p->{commands}}).
                '</ol><p>'.ufw_escape(ufw_text('batch_note')).'</p>';
        $button = ufw_text($number.'_delete', $n);
    } elsif ($view eq 'review') {
        $html = &ui_subheading(ufw_text('review')).'<pre>'.ufw_escape($p->{command}).'</pre>';
        $html .= '<p>'.ufw_escape(ufw_text('service')).'</p>'.ufw_services($p->{services}) if @{$p->{services}};
        my $change = $p->{change};
        $html .= '<p>'.ufw_escape(ufw_text($change.'_note')).'</p>' if $change =~ /^(enable|disable|default|delete)$/;
        $html .= '<pre>'.ufw_escape($p->{saved}).'</pre>' if exists $p->{saved};
        $html .= &ui_subheading(ufw_text('other_overlap')).ufw_overlap($p->{overlap}) if exists $p->{overlap};
        $button = ufw_text('apply');
    } else {
        &error(ufw_text('err_start'));
    }
    return $html.&ui_form_start('change.cgi', 'post').&ui_hidden('step', 'apply').
           &ui_hidden('token', $p->{token}).&ui_form_end([[undef, $button]]).ufw_link('back');
}
1;
