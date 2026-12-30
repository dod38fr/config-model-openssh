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
    'class_description' => 'This configuration class was generated from sshd_system documentation.
by L<parse-man.pl|https://github.com/dod38fr/config-model-openssh/contrib/parse-man.pl>
',
    'element' => [
      {
        'choice' => [
          'any',
          'inet',
          'inet6'
        ],
        'description' => 'Specifies which address family should be used by L<sshd(8)>. Valid arguments
are B<any> (the default), B<inet> (use IPv4 only), or B<inet6> (use IPv6 only).',
        'name' => 'AddressFamily',
        'type' => 'leaf',
        'upstream_default' => 'any',
        'value_type' => 'enum'
      },
      {
        'description' => 'Specifies the filesystem path used for forwarded ssh-agent1 sockets. Sockets
may be created in either a shared location or a user-specific directory.
User-specific directories are specified by prefixing the path name with
B<user:> L<sshd(8)> will ensure the directory exists and create the listening
socket directly in it. Relative user-specific directory paths will be created
relative to the user\'s $ B<HOME> directory.

Shared directories may be specified by prefixing an absolute path name with
B<shared:> In this case, a temporary subdirectory will be created under the
specified directory and the listening agent socket will be created in that.

B<AgentSocketPath> accepts the tokens described in the I<TOKENS> section. The
default path specification is user:.ssh/agent',
        'name' => 'AgentSocketPath',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the ciphers allowed. Multiple ciphers must be comma-separated. If the
specified list begins with a \'+\' character, then the specified ciphers will be
appended to the default set instead of replacing them. If the specified list
begins with a \'-\' character, then the specified ciphers (including wildcards)
will be removed from the default set instead of replacing them. If the
specified list begins with a \'^\' character, then the specified ciphers will be
placed at the head of the default set.

The supported ciphers are:

B<3des-cbc> B<aes128-cbc> B<aes192-cbc> B<aes256-cbc> B<aes128-ctr>
B<aes192-ctr> B<aes256-ctr> B<aes128-gcm@openssh.com> B<aes256-gcm@openssh.com>
B<chacha20-poly1305@openssh.com>

The default is: chacha20-poly1305@openssh.com, aes128-gcm@openssh.com,
aes256-gcm@openssh.com, aes128-ctr, aes192-ctr, aes256-ctr

The list of available ciphers may also be obtained using Qq ssh -Q cipher .',
        'name' => 'Ciphers',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'choice' => [
          'delayed',
          'no',
          'yes'
        ],
        'description' => 'Specifies whether compression is enabled after the user has authenticated
successfully. The argument must be B<yes> B<delayed> (a legacy synonym for
B<yes )> or B<no> The default is B<yes>

Compression applies to all traffic that flows over the SSH connection. If
untrusted traffic (such as an open port-forward) is permitted over the
connection alongside trusted traffic, then compression may leak information
about session contents. For this reason, it is not recommended to enable
compression for connections that share trusted and untrusted traffic.',
        'name' => 'Compression',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'enum'
      },
      {
        'description' => 'Specifies whether the distribution-specified extra version suffix is included
during initial protocol handshake. The default is B<yes>',
        'name' => 'DebianBanner',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'choice' => [
          'md5',
          'sha256'
        ],
        'description' => 'Specifies the hash algorithm used when logging key fingerprints. Valid options
are: B<md5> and B<sha256> The default is B<sha256>',
        'name' => 'FingerprintHash',
        'type' => 'leaf',
        'upstream_default' => 'sha256',
        'value_type' => 'enum'
      },
      {
        'description' => 'Specifies whether to automatically destroy the user\'s credentials cache on
logout. The default is B<yes>',
        'name' => 'GSSAPICleanupCredentials',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Accept delegated credentials on the server side. The default is B<yes>',
        'name' => 'GSSAPIDelegateCredentials',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Determines whether to be strict about the identity of the GSSAPI acceptor a
client authenticates against. If set to B<yes> then the client must
authenticate against the host service on the current hostname. If set to B<no>
then the client may authenticate against any service key stored in the
machine\'s default store. This facility is provided to assist with operation on
multi homed machines. The default is B<yes> This option may not be effective in
Windows Active Directory environments.',
        'name' => 'GSSAPIStrictAcceptorCheck',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Specifies a file containing a public host certificate. The certificate\'s public
key must match a private host key already specified by B<HostKey> The default
behaviour of L<sshd(8)> is not to load any certificates.',
        'name' => 'HostCertificate',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies a file containing a private host key used by SSH. The defaults are
/etc/ssh/ssh_host_ecdsa_key /etc/ssh/ssh_host_ed25519_key
/etc/ssh/ssh_host_mldsa44_ed25519_key and /etc/ssh/ssh_host_rsa_key

Note that L<sshd(8)> will refuse to use a file if it is group/world-accessible
and that the B<HostKeyAlgorithms> option restricts which of the keys are
actually used by L<sshd(8)>.

It is possible to have multiple host key files. It is also possible to specify
public host key files instead. In this case operations on the private key will
be delegated to an ssh-agent1.',
        'name' => 'HostKey',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Identifies the UNIX-domain socket used to communicate with an agent that has
access to the private host keys. If the string Qq SSH_AUTH_SOCK is specified,
the location of the socket will be read from the B<SSH_AUTH_SOCK> environment
variable.',
        'name' => 'HostKeyAgent',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the host key signature algorithms that the server offers. The default
for this option is: ssh-ed25519-cert-v01@openssh.com,
ecdsa-sha2-nistp256-cert-v01@openssh.com,
ecdsa-sha2-nistp384-cert-v01@openssh.com,
ecdsa-sha2-nistp521-cert-v01@openssh.com, sk-ssh-ed25519-cert-v01@openssh.com,
sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,
webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,
rsa-sha2-512-cert-v01@openssh.com, rsa-sha2-256-cert-v01@openssh.com,
ssh-mldsa44-ed25519-cert, ssh-ed25519, ecdsa-sha2-nistp256,
ecdsa-sha2-nistp384, ecdsa-sha2-nistp521, sk-ssh-ed25519@openssh.com,
sk-ecdsa-sha2-nistp256@openssh.com,
webauthn-sk-ecdsa-sha2-nistp256@openssh.com, rsa-sha2-512, rsa-sha2-256,
ssh-mldsa44-ed25519

The list of available signature algorithms may also be obtained using Qq ssh -Q
HostKeyAlgorithms .',
        'name' => 'HostKeyAlgorithms',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies whether L<sshd(8)> should ignore the user\'s ~/.ssh/known_hosts during
B<HostbasedAuthentication> and use only the system-wide known hosts file
/etc/ssh/ssh_known_hosts The default is \'\'no\'\'',
        'name' => 'IgnoreUserKnownHosts',
        'type' => 'leaf',
        'upstream_default' => 'no',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'If AFS is active and the user has a Kerberos 5 TGT, attempt to acquire an AFS
token before accessing the user\'s home directory. The default is B<no>',
        'name' => 'KerberosGetAFSToken',
        'type' => 'leaf',
        'upstream_default' => 'no',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'If password authentication through Kerberos fails then the password will be
validated via any additional local mechanism such as /etc/passwd The default is
B<yes>',
        'name' => 'KerberosOrLocalPasswd',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Specifies whether to automatically destroy the user\'s ticket cache file on
logout. The default is B<yes>',
        'name' => 'KerberosTicketCleanup',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Specifies the permitted KEX (Key Exchange) algorithms that the server will
offer to clients. The ordering of this list is not important, as the client
specifies the preference order. Multiple algorithms must be comma-separated.

If the specified list begins with a \'+\' character, then the specified
algorithms will be appended to the default set instead of replacing them. If
the specified list begins with a \'-\' character, then the specified algorithms
(including wildcards) will be removed from the default set instead of replacing
them. If the specified list begins with a \'^\' character, then the specified
algorithms will be placed at the head of the default set.

The supported algorithms are:

B<curve25519-sha256> B<curve25519-sha256@libssh.org>
B<diffie-hellman-group1-sha1> B<diffie-hellman-group14-sha1>
B<diffie-hellman-group14-sha256> B<diffie-hellman-group16-sha512>
B<diffie-hellman-group18-sha512> B<diffie-hellman-group-exchange-sha1>
B<diffie-hellman-group-exchange-sha256> B<ecdh-sha2-nistp256>
B<ecdh-sha2-nistp384> B<ecdh-sha2-nistp521> B<mlkem768nistp256-sha256>
B<mlkem768x25519-sha256> B<sntrup761x25519-sha512>
B<sntrup761x25519-sha512@openssh.com>

The default is: mlkem768x25519-sha256, sntrup761x25519-sha512,
sntrup761x25519-sha512@openssh.com, curve25519-sha256,
curve25519-sha256@libssh.org, ecdh-sha2-nistp256, ecdh-sha2-nistp384,
ecdh-sha2-nistp521

The list of supported key exchange algorithms may also be obtained using Qq ssh
-Q KexAlgorithms .',
        'name' => 'KexAlgorithms',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the local addresses L<sshd(8)> should listen on. The following forms
may be used:

B<ListenAddress> I<hostname | address> [B<rdomain> I<domain> ] B<ListenAddress>
I<hostname : port> [B<rdomain> I<domain> ] B<ListenAddress> I<IPv4_address :
port> [B<rdomain> I<domain> ] B<ListenAddress> [I<hostname | address : port> ]
[B<rdomain> I<domain> ]

The optional B<rdomain> qualifier requests L<sshd(8)> listen in an explicit
routing domain. If I<port> is not specified, sshd will listen on the address
and all B<Port> options specified. The default is to listen on all local
addresses on the current default routing domain. Multiple B<ListenAddress>
options are permitted.

On Linux, routing domains are implemented using Virtual Routing and Forwarding
domains (VRFs); for more information, see ip-vrf8.',
        'name' => 'ListenAddress',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'The server disconnects after this time if the user has not successfully logged
in. If the value is 0, there is no time limit. The default is 120 seconds.',
        'name' => 'LoginGraceTime',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specify one or more overrides to B<LogLevel> An override consists of one or
more pattern lists that matches the source file, function and line number to
force detailed logging for. For example, an override pattern of:
kex.c:*:1000,*:kex_exchange_identification():*, packet.c:*

would enable detailed logging for line 1000 of kex.c everything in the Fn
kex_exchange_identification function, and all code in the packet.c file. This
option is intended for debugging and no overrides are enabled by default.',
        'name' => 'LogVerbose',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the available MAC (message authentication code) algorithms.

The MAC algorithm is used for data integrity protection. Multiple algorithms
must be comma-separated. If the specified list begins with a \'+\' character,
then the specified algorithms will be appended to the default set instead of
replacing them. If the specified list begins with a \'-\' character, then the
specified algorithms (including wildcards) will be removed from the default set
instead of replacing them. If the specified list begins with a \'^\' character,
then the specified algorithms will be placed at the head of the default set.

The algorithms that contain Qq -etm calculate the MAC after encryption
(encrypt-then-mac). These are considered safer and their use recommended. The
supported MACs are:

B<hmac-md5> B<hmac-md5-96> B<hmac-sha1> B<hmac-sha1-96> B<hmac-sha2-256>
B<hmac-sha2-512> B<umac-64@openssh.com> B<umac-128@openssh.com>
B<hmac-md5-etm@openssh.com> B<hmac-md5-96-etm@openssh.com>
B<hmac-sha1-etm@openssh.com> B<hmac-sha1-96-etm@openssh.com>
B<hmac-sha2-256-etm@openssh.com> B<hmac-sha2-512-etm@openssh.com>
B<umac-64-etm@openssh.com> B<umac-128-etm@openssh.com>

The default is: umac-64-etm@openssh.com, umac-128-etm@openssh.com,
hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com,
hmac-sha1-etm@openssh.com, umac-64@openssh.com, umac-128@openssh.com,
hmac-sha2-256, hmac-sha2-512, hmac-sha1

The list of available MAC algorithms may also be obtained using Qq ssh -Q mac .',
        'name' => 'MACs',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'cargo' => {
          'config_class_name' => 'Sshd::MatchBlock',
          'type' => 'node'
        },
        'description' => 'Introduces a conditional block. If all of the criteria on the B<Match> line are
satisfied, the keywords on the following lines override those set in the global
section of the config file, until either another B<Match> line or the end of
the file. If a keyword appears in multiple B<Match> blocks that are satisfied,
only the first instance of the keyword is applied.

The arguments to B<Match> are one or more criteria-pattern pairs or one of the
single token criteria: B<All> which matches all criteria, or B<Invalid-User>
which matches when the requested user-name does not match any known account.
The available criteria are B<User> B<Group> B<Host> B<LocalAddress>
B<LocalPort> B<Version> B<RDomain> and B<Address> (with B<RDomain> representing
the routing domain on which the connection was received; see ip-vrf8).

The match patterns may consist of single entries or comma-separated lists and
may use the wildcard and negation operators described in the I<PATTERNS>
section of ssh_config5.

The patterns in an B<Address> criteria may additionally contain addresses to
match in CIDR address/masklen format, such as 192.0.2.0/24 or 2001:db8::/32.
Note that the mask length provided must be consistent with the address - it is
an error to specify a mask length that is too long for the address or one with
bits set in this host portion of the address. For example, 192.0.2.0/33 and
192.0.2.0/8, respectively.

The B<Version> keyword matches against the version string of L<sshd(8)>, for
example \'\'OpenSSH_10.0\'\'

Only a subset of keywords may be used on the lines following a B<Match>
keyword. Available keywords are B<AcceptEnv> B<AllowAgentForwarding>
B<AllowGroups> B<AllowStreamLocalForwarding> B<AllowTcpForwarding>
B<AllowUsers> B<AuthenticationMethods> B<AuthorizedKeysCommand>
B<AuthorizedKeysCommandUser> B<AuthorizedKeysFile>
B<AuthorizedPrincipalsCommand> B<AuthorizedPrincipalsCommandUser>
B<AuthorizedPrincipalsFile> B<Banner> B<CASignatureAlgorithms>
B<ChannelTimeout> B<ChrootDirectory> B<ClientAliveCountMax>
B<ClientAliveInterval> B<DenyGroups> B<DenyUsers> B<DisableForwarding>
B<ExposeAuthInfo> B<ForceCommand> B<GatewayPorts> B<GSSAPIAuthentication>
B<HostbasedAcceptedAlgorithms> B<HostbasedAuthentication>
B<HostbasedUsesNameFromPacketOnly> B<IgnoreRhosts> B<Include> B<IPQoS>
B<KbdInteractiveAuthentication> B<KerberosAuthentication> B<LogLevel>
B<MaxAuthTries> B<MaxSessions> B<PAMServiceName> B<PasswordAuthentication>
B<PermitEmptyPasswords> B<PermitListen> B<PermitOpen> B<PermitRootLogin>
B<PermitTTY> B<PermitTunnel> B<PermitUserRC> B<PubkeyAcceptedAlgorithms>
B<PubkeyAuthentication> B<PubkeyAuthOptions> B<RefuseConnection> B<RekeyLimit>
B<RevokedKeys> B<SetEnv> B<StreamLocalBindMask> B<StreamLocalBindUnlink>
B<TrustedUserCAKeys> B<UnusedConnectionTimeout> B<X11DisplayOffset>
B<X11Forwarding> and B<X11UseLocalhost>',
        'name' => 'Match',
        'type' => 'list'
      },
      {
        'description' => 'Specifies the maximum number of concurrent unauthenticated connections to the
SSH daemon. Additional connections will be dropped until authentication
succeeds or the B<LoginGraceTime> expires for a connection.

Alternatively, random early drop can be enabled by specifying the three colon
separated values start:rate:full (e.g. "10:30:60"). The default is 10:30:100.
L<sshd(8)> will refuse connection attempts with a probability of rate/100 (30%)
if there are currently start (10) unauthenticated connections. The probability
increases linearly and all connection attempts are refused if the number of
unauthenticated connections reaches full (60).',
        'name' => 'MaxStartups',
        'type' => 'leaf',
        'upstream_default' => '10',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the L<moduli(5)> file that contains the Diffie-Hellman groups used
for the \'\'diffie-hellman-group-exchange-sha1\'\' and
\'\'diffie-hellman-group-exchange-sha256\'\' key exchange methods. The default is
/etc/ssh/moduli',
        'name' => 'ModuliFile',
        'type' => 'leaf',
        'upstream_default' => '/etc/ssh/moduli',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies whether ~/.ssh/environment and B<environment=> options in
~/.ssh/authorized_keys are processed by L<sshd(8)>. Valid options are B<yes>
B<no> or a pattern-list specifying which environment variable names to accept
(for example Qq LANG, LC_* ) . The default is B<no> Enabling environment
processing may enable users to bypass access restrictions in some
configurations using mechanisms such as B<LD_PRELOAD>',
        'name' => 'PermitUserEnvironment',
        'type' => 'leaf',
        'upstream_default' => 'no',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Specifies the number of unauthenticated connections allowed from a given source
address, or \'\'none\'\' if there is no limit. This limit is applied in addition to
B<MaxStartups> whichever is lower. The default is B<none>',
        'name' => 'PerSourceMaxStartups',
        'type' => 'leaf',
        'upstream_default' => 'none',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the number of bits of source address that are grouped together for
the purposes of applying PerSourceMaxStartups limits. Values for IPv4 and
optionally IPv6 may be specified, separated by a colon. The default is
B<32:128> which means each address is considered individually.',
        'name' => 'PerSourceNetBlockSize',
        'type' => 'leaf',
        'upstream_default' => '32:128',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Controls penalties for various conditions that may represent attacks on
L<sshd(8)>. If a penalty is enforced against a client then its source address
and any others in the same network, as defined by B<PerSourceNetBlockSize> will
be refused connection for a period.

A penalty doesn\'t affect concurrent connections in progress, but multiple
penalties from the same source from concurrent connections will accumulate up
to a maximum. Conversely, penalties are not applied until a minimum threshold
time has been accumulated.

Penalties are enabled by default with the default settings listed below but may
disabled using the B<no> keyword. The defaults may be overridden by specifying
one or more of the keywords below, separated by whitespace. All keywords accept
arguments, e.g. Qq crash:2m .

B<crash:duration> Specifies how long to refuse clients that cause a crash of
L<sshd(8)>(default:90s). B<authfail:duration> Specifies how long to refuse
clients that disconnect after making one or more unsuccessful authentication
attempts (default: 5s). B<invaliduser:duration> Specifies how long to refuse
clients that attempt to log in with an invalid user (default: 5s).
B<refuseconnection:duration> Specifies how long to refuse clients that were
administratively prohibited connection via the B<RefuseConnection> option
(default: 10s). B<noauth:duration> Specifies how long to refuse clients that
disconnect without attempting authentication (default: 1s). This timeout should
be used cautiously otherwise it may penalise legitimate scanning tools such as
ssh-keyscan1. B<grace-exceeded:duration> Specifies how long to refuse clients
that fail to authenticate after B<LoginGraceTime> (default: 10s).
B<max:duration> Specifies the maximum time a particular source address range
will be refused access for (default: 10m). Repeated penalties will accumulate
up to this maximum. B<min:duration> Specifies the minimum penalty that must
accrue before enforcement begins (default: 15s). B<max-sources4:number ,
max-sources6:number> Specifies the maximum number of client IPv4 and IPv6
address ranges to track for penalties (default: 65536 for both).
B<overflow:mode> Controls how the server behaves when B<max-sources4> or
B<max-sources6> is exceeded. There are two operating modes: B<deny-all> which
denies all incoming connections other than those exempted via
B<PerSourcePenaltyExemptList> until a penalty expires, and B<permissive> which
allows new connections by removing existing penalties early (default:
permissive). Note that client penalties below the B<min> threshold count
against the total number of tracked penalties. IPv4 and IPv6 addresses are
tracked separately, so an overflow in one will not affect the other.
B<overflow6:mode> Allows specifying a different overflow mode for IPv6
addresses. The default it to use the same overflow mode as was specified for
IPv4.',
        'name' => 'PerSourcePenalties',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies a comma-separated list of addresses to exempt from penalties. This
list may contain wildcards and CIDR address/masklen ranges. Note that the mask
length provided must be consistent with the address - it is an error to specify
a mask length that is too long for the address or one with bits set in this
host portion of the address. For example, 192.0.2.0/33 and 192.0.2.0/8,
respectively. The default is not to exempt any addresses.',
        'name' => 'PerSourcePenaltyExemptList',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the file that contains the process ID of the SSH daemon, or B<none>
to not write one. The default is /run/sshd.pid',
        'name' => 'PidFile',
        'type' => 'leaf',
        'upstream_default' => '/run/sshd',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the port number that L<sshd(8)> listens on. The default is 22.
Multiple options of this type are permitted. See also B<ListenAddress>',
        'name' => 'Port',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies whether L<sshd(8)> should print the date and time of the last user
login when a user logs in interactively. The default is B<yes>',
        'name' => 'PrintLastLog',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Specifies whether L<sshd(8)> should print /etc/motd when a user logs in
interactively. (On some systems it is also printed by the shell, /etc/profile
or equivalent.) The default is B<yes>',
        'name' => 'PrintMotd',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Specifies the minimum RSA key size (in bits) that L<sshd(8)> will accept. User
and host-based authentication keys smaller than this limit will be refused. The
default is B<1024> bits. Note that this limit may only be raised from the
default.',
        'name' => 'RequiredRSASize',
        'type' => 'leaf',
        'upstream_default' => '1024',
        'value_type' => 'integer'
      },
      {
        'description' => 'Specifies a path to a library that will be used when loading FIDO
authenticator-hosted keys, overriding the default of using the built-in USB HID
support.',
        'name' => 'SecurityKeyProvider',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Overrides the default path to the B<sshd-auth> binary that is invoked to
complete user authentication. The default is /usr/lib/openssh/sshd-auth This
option is intended for use by tests.',
        'name' => 'SshdAuthPath',
        'type' => 'leaf',
        'upstream_default' => '/usr/lib/openssh/sshd',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Overrides the default path to the B<sshd-session> binary that is invoked to
handle each connection. The default is /usr/lib/openssh/sshd-session This
option is intended for use by tests.',
        'name' => 'SshdSessionPath',
        'type' => 'leaf',
        'upstream_default' => '/usr/lib/openssh/sshd',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies whether L<sshd(8)> should check file modes and ownership of the
user\'s files and home directory before accepting login. This is normally
desirable because novices sometimes accidentally leave their directory or files
world-writable. The default is B<yes> Note that this does not apply to
B<ChrootDirectory> whose permissions and ownership are checked unconditionally.',
        'name' => 'StrictModes',
        'type' => 'leaf',
        'upstream_default' => 'yes',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'cargo' => {
          'mandatory' => '1',
          'type' => 'leaf',
          'value_type' => 'uniline'
        },
        'description' => 'Configures an external subsystem (e.g. file transfer daemon). Arguments should
be a subsystem name and a command (with optional arguments) to execute upon
subsystem request.

The command B<sftp-server> implements the SFTP file transfer subsystem.

Alternately the name B<internal-sftp> implements an in-process SFTP server.
This may simplify configurations using B<ChrootDirectory> to force a different
filesystem root on clients. It accepts the same command line arguments as
B<sftp-server> and even though it is in-process, settings such as B<LogLevel>
or B<SyslogFacility> do not apply to it and must be set explicitly via command
line arguments.

By default no subsystems are defined.',
        'index_type' => 'string',
        'name' => 'Subsystem',
        'type' => 'hash'
      },
      {
        'choice' => [
          'AUTH',
          'DAEMON',
          'LOCAL0',
          'LOCAL1',
          'LOCAL2',
          'LOCAL3',
          'LOCAL4',
          'LOCAL5',
          'LOCAL6',
          'LOCAL7',
          'USER'
        ],
        'description' => 'Gives the facility code that is used when logging messages from L<sshd(8)>. The
possible values are: DAEMON, USER, AUTH, LOCAL0, LOCAL1, LOCAL2, LOCAL3,
LOCAL4, LOCAL5, LOCAL6, LOCAL7. The default is AUTH.',
        'name' => 'SyslogFacility',
        'type' => 'leaf',
        'upstream_default' => 'AUTH',
        'value_type' => 'enum'
      },
      {
        'choice' => [
          'all',
          'no',
          'transport',
          'yes'
        ],
        'description' => 'Specifies whether the system should send keepalive messages on TCP sockets it
has opened. If they are sent, failure of the connection or crash of one of the
endpoints may be more promptly detected. However, this means that connections
may terminate if the connection is suffers a transient disruption.

The argument must be B<transport> to enable TCP keepalive messages on the SSH
transport connection to the client, B<yes> which is an alias for B<transport>
B<all> to enable TCP keepalive messages on all sockets opened by L<sshd(8)>,
including sockets created for X11 or port forwarding, or B<no> to disable TCP
keepalive messages. The default is B<transport>

See also B<ClientAliveInterval> for a more robust connection failure detection
mechanism that works at the SSH protocol level.

This option was formerly called B<KeepAlive>',
        'name' => 'TCPKeepAlive',
        'type' => 'leaf',
        'upstream_default' => 'transport',
        'value_type' => 'enum'
      },
      {
        'description' => 'Specifies whether L<sshd(8)> should look up the remote host name, and to check
that the resolved host name for the remote IP address maps back to the very
same IP address.

If this option is set to B<no> (the default) then only addresses and not host
names may be used in ~/.ssh/authorized_keys B<from> and B<sshd_config> B<Match>
B<Host> directives.',
        'name' => 'UseDNS',
        'type' => 'leaf',
        'upstream_default' => 'no',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Enables the Pluggable Authentication Module interface. If set to B<yes> this
will enable PAM authentication using B<KbdInteractiveAuthentication> and
B<PasswordAuthentication> in addition to PAM account and session module
processing for all authentication types.

Because PAM keyboard-interactive authentication usually serves an equivalent
role to password authentication, you should disable either
B<PasswordAuthentication> or B<KbdInteractiveAuthentication>

If B<UsePAM> is enabled, you will not be able to run L<sshd(8)> as a non-root
user. The default is B<no>',
        'name' => 'UsePAM',
        'type' => 'leaf',
        'upstream_default' => 'no',
        'value_type' => 'boolean',
        'write_as' => [
          'no',
          'yes'
        ]
      },
      {
        'description' => 'Optionally specifies additional text to append to the SSH protocol banner sent
by the server upon connection. The default is B<none>',
        'name' => 'VersionAddendum',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Controls whether warnings are logged when the cryptographic algorithms
negotiated for the connection are weak or otherwise recommended against.
Warnings may be disabled by turning off a specific warning or by disabling all
warnings. Warnings about connections that don\'t use a post-quantum key exchange
may be disabled using the B<no-pq-kex> flag. B<no> will disable all warnings.
The default, equivalent to B<yes> is to enable all warnings.',
        'name' => 'WarnWeakCrypto',
        'type' => 'leaf',
        'value_type' => 'uniline'
      },
      {
        'description' => 'Specifies the full pathname of the L<xauth(1)> program, or B<none> to not use
one. The default is /usr/bin/xauth',
        'name' => 'XAuthLocation',
        'type' => 'leaf',
        'upstream_default' => '/usr/bin/xauth',
        'value_type' => 'uniline'
      }
    ],
    'generated_by' => 'parse-man.pl from sshd_system  10.6p2 doc',
    'include' => [
      'Sshd::MatchElement'
    ],
    'license' => 'LGPL2',
    'name' => 'Sshd',
    'rw_config' => {
      'backend' => 'OpenSsh::Sshd',
      'config_dir' => '/etc/ssh',
      'file' => 'sshd_config',
      'os_config_dir' => {
        'darwin' => '/etc'
      }
    }
  }
]
;
