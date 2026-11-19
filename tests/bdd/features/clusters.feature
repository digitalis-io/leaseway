# Named clusters defined in a file by the administrator, and how a credential
# is matched to one. A fake Vault answers for the role and its connection;
# a fake cqlai reports how the console was started. Everything is local, each
# scenario has its own Vault, Leaseway and directory and runs in parallel; all
# are removed in the After hook.
# The fake Vault names the connection behind every role "cass1" unless a
# scenario says otherwise, and the fake database address it holds for it is
# "vault.internal", so a console that lands there did not use a cluster.
Feature: Clusters

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"

  Scenario: The configured clusters are listed
    Given Leaseway has this clusters file:
      """
      clusters:
        - name: prod
          engine: cassandra
          address: 10.0.0.10:9042
          tls: {enabled: true}
        - name: staging
          engine: cassandra
          address: stg.internal
          tls: {enabled: true, verify: false}
        - name: lab
          engine: cassandra
          address: lab.internal:9142
      """
    And I am signed in as "alice"
    When I list the clusters
    Then the clusters listed are "prod cassandra 10.0.0.10:9042 verified, staging cassandra stg.internal:9042 unverified, lab cassandra lab.internal:9142 plain"

  Scenario: The cluster list needs a session
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: prod, engine: cassandra, address: h}
      """
    When I list the clusters
    Then Leaseway answers with status 401

  Scenario: A cluster that names the credential's connection serves it
    Given Leaseway has this clusters file:
      """
      clusters:
        - name: prod
          engine: cassandra
          address: 10.0.0.10:9042
          match: {mount: database, connection: cass1}
        - name: staging
          engine: cassandra
          address: stg.internal
          match: {mount: database}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault knows the database at "vault.internal" on port 9042 with TLS off
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    Then my credential is served by the cluster "prod"
    When I ask for a console on my credential
    And I open the console
    Then the console prints "HOST=10.0.0.10 PORT=9042"

  Scenario: A cluster that names only the mount serves the other connections
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: prod, engine: cassandra, address: 10.0.0.10, match: {mount: database, connection: other}}
        - {name: staging, engine: cassandra, address: stg.internal, match: {mount: database}}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    Then my credential is served by the cluster "staging"

  Scenario: A user who cannot read the connection still gets a cluster that names only the mount
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: prod, engine: cassandra, address: 10.0.0.10, match: {mount: database, connection: cass1}}
        - {name: staging, engine: cassandra, address: stg.internal, match: {mount: database}}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    Then my credential is served by the cluster "staging"

  Scenario: The only cluster is used when it makes no claim of its own
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: only, engine: cassandra, address: only.internal}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault knows the database at "vault.internal" on port 9042 with TLS off
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    Then my credential is served by the cluster "only"

  Scenario: Without a matching cluster the address read from the Vault is used
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: prod, engine: cassandra, address: 10.0.0.10, match: {mount: database, connection: not-this-one}}
        - {name: lab, engine: cassandra, address: lab.internal, match: {mount: lab}}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault knows the database at "vault.internal" on port 9042 with TLS off
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    Then my credential connects to "vault.internal:9042" as set by "vault"

  Scenario: Two equally good clusters are not guessed between
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: a, engine: cassandra, address: a.internal, match: {mount: database}}
        - {name: b, engine: cassandra, address: b.internal, match: {mount: database}}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections
    And I am signed in as "alice"
    When I request credentials for the role "readonly" on the mount "database"
    Then my credential has no known database address
    When I ask for a console on my credential
    Then the response asks for the database address

  Scenario: A user can pick any configured cluster
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: a, engine: cassandra, address: a.internal, match: {mount: database}}
        - {name: b, engine: cassandra, address: b.internal, match: {mount: database}}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "b"
    Then Leaseway answers with status 201
    And my credential is served by the cluster "b"
    When I open the console
    Then the console prints "HOST=b.internal PORT=9042"

  Scenario Outline: A cluster request must name one cluster and nothing else
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: a, engine: cassandra, address: a.internal}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When <request>
    Then Leaseway answers with status 400

    Examples:
      | request                                                                                  |
      | I ask for a console on my credential in the cluster "nowhere"                            |
      | I ask for a console on my credential in the cluster "a" and also type the host "x.example" |

  Scenario: A cluster's own TLS settings are used
    Given Leaseway has this clusters file:
      """
      clusters:
        - name: secure
          engine: cassandra
          address: s.internal
          tls: {enabled: true, ca_file: /etc/leaseway/ca.pem}
        - name: lax
          engine: cassandra
          address: l.internal
          tls: {enabled: true, verify: false}
        - {name: plain, engine: cassandra, address: p.internal}
      """
    And Leaseway uses the server-wide CA "/etc/leaseway/other-ca.pem"
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "secure"
    And I open the console
    Then the console prints "TLS=on"
    And the console prints "SKIP=off"
    And the console prints "CA=/etc/leaseway/ca.pem"

  Scenario Outline: Each cluster brings its own TLS mode
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: lax, engine: cassandra, address: l.internal, tls: {enabled: true, verify: false}}
        - {name: plain, engine: cassandra, address: p.internal}
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "<cluster>"
    And I open the console
    Then the console prints "TLS=<tls>"
    And the console prints "SKIP=<skip>"

    Examples:
      | cluster | tls | skip |
      | lax     | on  | on   |
      | plain   | off | off  |

  Scenario: An address typed by a user uses the server-wide CA, not a cluster's
    Given Leaseway has this clusters file:
      """
      clusters:
        - {name: secure, engine: cassandra, address: s.internal, tls: {enabled: true, ca_file: /etc/leaseway/ca.pem}}
      """
    And Leaseway uses the server-wide CA "/etc/leaseway/other-ca.pem"
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And the Vault does not let users read database connections
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "typed.example" port 9142 with TLS
    And I open the console
    Then the console prints "CA=/etc/leaseway/other-ca.pem"
