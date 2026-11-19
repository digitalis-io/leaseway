# Client certificates for databases that demand mutual TLS. The certificate
# can come from files the administrator names, from a Vault secret, from Vault's
# PKI engine, or from the user. Real certificates are generated for each run, so
# the checks that read and match them are the real ones. A fake cqlai reports
# the certificate it was given. Everything is local and temporary; each
# scenario has its own Vault, Leaseway and directory and runs in parallel, and
# all are removed in the After hook.
# The private key is the most sensitive thing here, so several scenarios check
# it appears in no response, log or environment.
Feature: Client certificates

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway has no database address configured
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections

  Scenario: A cluster that names certificate files presents them
    Given the client certificate files hold the certificate "filescert"
    And Leaseway has this clusters file:
      """
      clusters:
        - name: secure
          engine: cassandra
          address: s.internal:9142
          tls:
            enabled: true
            client: {source: files, cert_file: $CERT_FILE, key_file: $KEY_FILE}
      """
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "secure"
    And I open the console
    Then the console presented the client certificate "filescert"
    And the console environment never holds a private key

  Scenario: A cluster that reads the certificate from a Vault secret uses the user's token
    Given the Vault holds the secret "secret/data/cassandra/client" with the client certificate "kvcert"
    And Leaseway has this clusters file:
      """
      clusters:
        - name: secure
          engine: cassandra
          address: s.internal:9142
          tls:
            enabled: true
            client: {source: vault_kv, mount: secret, path: cassandra/client}
      """
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "secure"
    And I open the console
    Then the console presented the client certificate "kvcert"
    And the Vault read the secret "secret/data/cassandra/client" with the token from my sign-in

  Scenario: A cluster that issues a certificate names it after the user and keeps it short
    Given the Vault issues client certificates as "pkicert"
    And Leaseway has this clusters file:
      """
      clusters:
        - name: secure
          engine: cassandra
          address: s.internal:9142
          tls:
            enabled: true
            client: {source: vault_pki, mount: pki, role: cassandra-client}
      """
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "secure"
    And I open the console
    Then the console presented the client certificate "pkicert"
    And the Vault was asked to issue a certificate for "alice" with the token from my sign-in
    And the issued certificate lasts no longer than the credential

  Scenario: A cluster without a client certificate presents none
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: plain, engine: cassandra, address: p.internal, tls: {enabled: true}}
      """
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "plain"
    And I open the console
    Then the console has no client certificate

  Scenario: A user can name a Vault secret for an address they typed
    Given the Vault holds the secret "secret/data/team/cassandra" with the client certificate "teamcert"
    And Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" with the client certificate from the secret "secret" at "team/cassandra"
    And I open the console
    Then the console presented the client certificate "teamcert"
    And the Vault read the secret "secret/data/team/cassandra" with the token from my sign-in

  Scenario: A user can ask Vault to issue a certificate for an address they typed
    Given the Vault issues client certificates as "typedpki"
    And Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" with a client certificate issued by "pki" role "cassandra-client"
    And I open the console
    Then the console presented the client certificate "typedpki"

  Scenario Outline: A certificate Vault will not hand over is explained
    Given <setup>
    And Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" with the client certificate from the secret "secret" at "team/cassandra"
    Then Leaseway answers with status 400
    And the error mentions "<message>"

    Examples:
      | setup                                                                       | message                                                          |
      | the Vault does not let users read the secret "secret/data/team/cassandra"    | Your policy does not allow reading secret/team/cassandra.        |
      | the Vault holds the secret "secret/data/team/cassandra" with only a certificate | The secret at secret/team/cassandra needs the fields certificate and private_key. |
      | the Vault holds the secret "secret/data/team/cassandra" with an expired client certificate | The client certificate expired on |

  Scenario: Issuing a certificate that policy forbids is explained
    Given the Vault does not let users issue client certificates
    And Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" with a client certificate issued by "pki" role "cassandra-client"
    Then Leaseway answers with status 400
    And the error says "Your policy does not allow issuing certificates from pki/issue/cassandra-client."

  Scenario: Upload is off unless the server allows it
    Given Leaseway has no database address configured
    And I am signed in as "alice"
    When I ask which optional features the server has
    Then certificate upload is off

  Scenario: An upload is refused when the server does not allow it
    Given Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    And the Vault issues client certificates as "mine"
    When I ask for a console on my credential at "db.team.example" with the uploaded certificate "mine"
    Then Leaseway answers with status 403
    And the error says "This server does not allow uploading certificates."

  Scenario: A user can upload a certificate when the server allows it
    Given Leaseway lets users upload certificates
    And I am signed in as "alice"
    And the Vault issues client certificates as "mine"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask which optional features the server has
    Then certificate upload is on
    When I ask for a console on my credential at "db.team.example" with the uploaded certificate "mine"
    And I open the console
    Then the console presented the client certificate "mine"
    And the private key of "mine" appears nowhere in what Leaseway sent or logged

  Scenario Outline: A bad upload is explained and nothing is kept
    Given Leaseway lets users upload certificates
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When <request>
    Then Leaseway answers with status 400
    And the error says "<message>"
    And my credential has no known database address

    Examples:
      | request                                                                                         | message                                                                           |
      | I ask for a console on my credential at "db.team.example" with a mismatched uploaded certificate | The client certificate and key could not be read, or do not belong together.      |
      | I ask for a console on my credential at "db.team.example" with an uploaded certificate that is not a certificate | The client certificate and key could not be read, or do not belong together. |

  Scenario: An expired upload is refused
    Given Leaseway lets users upload certificates
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" with an expired uploaded certificate
    Then Leaseway answers with status 400
    And the error mentions "The client certificate expired on"

  Scenario: A cluster that asks users for a certificate takes an upload even when uploads are off elsewhere
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: bring-your-own, engine: cassandra, address: b.internal, tls: {enabled: true, client: {source: upload}}}
      """
    And the Vault issues client certificates as "byo"
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "bring-your-own" without a certificate
    Then Leaseway answers with status 400
    And the error says "Provide the client certificate and key."
    When I ask for a console on my credential in the cluster "bring-your-own" with the uploaded certificate "byo"
    And I open the console
    Then the console presented the client certificate "byo"

  Scenario: A cluster that supplies its own certificate does not take one from the user
    Given the Vault holds the secret "secret/data/other" with the client certificate "other"
    And Leaseway has this clusters file:
      """
      clusters:
        - name: managed
          engine: cassandra
          address: m.internal
          tls: {enabled: true, client: {source: vault_kv, mount: secret, path: cassandra/client}}
      """
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "managed" with the Vault secret "secret" at "other"
    Then Leaseway answers with status 400
    And the error says "This cluster does not take a certificate from you."

  Scenario: A user cannot point the server at its own files
    Given the client certificate files hold the certificate "serverfile"
    And Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" with the server's own certificate files as the source
    Then Leaseway answers with status 400
    And my credential has no known database address

  Scenario: A client certificate needs TLS
    Given Leaseway has no database address configured
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" without TLS and a client certificate
    Then Leaseway answers with status 400
    And the error says "A client certificate needs TLS."
