use strict;
use warnings;
use v5.20;
use utf8;

return [
  {
    'accept' => [
      '.*',
      {
        'summary' => 'boilerplate parameter that may hide a typo',
        'type' => 'leaf',
        'value_type' => 'uniline',
        'warn' => 'Unknown parameter. Please make sure there\'s no typo and contact the author'
      }
    ],
    'class_description' => 'This configuration class was generated from ssh_system documentation.
by L<parse-man.pl|https://github.com/dod38fr/config-model-openssh/contrib/parse-man.pl>
',
    'element' => [
      {
        'cargo' => {
          'config_class_name' => 'Ssh::HostElement',
          'type' => 'node'
        },
        'description' => 'Restricts the following declarations (up to the next B<Host> or B<Match>
keyword) to be only for those hosts that match one of the patterns given after
the keyword. If more than one pattern is provided, they should be separated by
whitespace. A single \'*\' as a pattern can be used to provide global defaults
for all hosts. The host is usually the I<hostname> argument given on the
command line (see the B<CanonicalizeHostname> keyword for exceptions).

A pattern entry may be negated by prefixing it with an exclamation mark (\'!\' )
If a negated entry is matched, then the B<Host> entry is ignored, regardless of
whether any other patterns on the line match. Negated matches are therefore
useful to provide exceptions for wildcard matches.

See I<PATTERNS> for more information on patterns.',
        'index_type' => 'string',
        'name' => 'Host',
        'ordered' => '1',
        'type' => 'hash'
      },
      {
        'cargo' => {
          'config_class_name' => 'Ssh::HostElement',
          'type' => 'node'
        },
        'description' => 'Restricts the following declarations (up to the next B<Host> or B<Match>
keyword) to be used only when the conditions following the B<Match> keyword are
satisfied. Match conditions are specified using one or more criteria or the
single token B<all> which always matches. The available criteria keywords are:
B<canonical> B<final> B<exec> B<localnetwork> B<host> B<originalhost> B<tagged>
B<command> B<user> B<localuser> and B<version> The B<all> criteria must appear
alone or immediately after B<canonical> or B<final> Other criteria may be
combined arbitrarily. All criteria but B<all> B<canonical> and B<final> require
an argument. Criteria may be negated by prepending an exclamation mark (\'!\' )

The B<canonical> keyword matches only when the configuration file is being
re-parsed after hostname canonicalization (see the B<CanonicalizeHostname>
option). This may be useful to specify conditions that work with canonical host
names only.

The B<final> keyword requests that the configuration be re-parsed (regardless
of whether B<CanonicalizeHostname> is enabled), and matches only during this
final pass. If B<CanonicalizeHostname> is enabled, then B<canonical> and
B<final> match during the same pass.

The B<exec> keyword executes the specified command under the user\'s shell. If
the command returns a zero exit status then the condition is considered true.
Commands containing whitespace characters must be quoted. Arguments to B<exec>
accept the tokens described in the I<TOKENS> section.

The B<localnetwork> keyword matches the addresses of active local network
interfaces against the supplied list of networks in CIDR format. This may be
convenient for varying the effective configuration on devices that roam between
networks. Note that network address is not a trustworthy criteria in many
situations (e.g. when the network is automatically configured using DHCP) and
so caution should be applied if using it to control security-sensitive
configuration.

The other keywords\' criteria must be single entries or comma-separated lists
and may use the wildcard and negation operators described in the I<PATTERNS>
section.

The criteria for the B<host> keyword are matched against the target hostname,
after any substitution by the B<Hostname> or B<CanonicalizeHostname> options.
The B<originalhost> keyword matches against the hostname as it was specified on
the command-line.

The B<tagged> keyword matches a tag name specified by a prior B<Tag> directive
or on the L<ssh(1)> command-line using the -B<P> flag. The B<command> keyword
matches the remote command that has been requested, or the subsystem name that
is being invoked (e.g. Qq sftp for an SFTP session). The empty string will
match the case where a command or tag has not been specified, i.e. \'Match tag \'
The B<version> keyword matches against the version string of L<ssh(1)>, for
example \'\'OpenSSH_10.0\'\'

The B<user> keyword matches against the target username on the remote host. The
B<localuser> keyword matches against the name of the local user running
L<ssh(1)> (this keyword may be useful in system-wide B<ssh_config> files).

Finally, the B<sessiontype> keyword matches the requested session type, which
may be one of B<shell> for interactive sessions, B<exec> for command execution
sessions, B<subsystem> for subsystem invocations such as L<sftp(1)>, or B<none>
for transport-only sessions, such as when L<ssh(1)> is started with the -B<N>
flag.',
        'index_type' => 'string',
        'name' => 'Match',
        'ordered' => '1',
        'type' => 'hash'
      }
    ],
    'generated_by' => 'parse-man.pl from ssh_system  10.6p2 doc',
    'include' => [
      'Ssh::HostElement'
    ],
    'include_after' => 'Host',
    'license' => 'LGPL2',
    'name' => 'Ssh',
    'rw_config' => {
      'auto_create' => '1',
      'backend' => 'OpenSsh::Ssh',
      'config_dir' => '~/.ssh',
      'file' => 'config'
    }
  }
]
;
