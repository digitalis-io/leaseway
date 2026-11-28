# Where a console connects. The address comes from the server's own setting if
# there is one, otherwise from the Vault connection behind the role, otherwise
# from the user, who is asked when they open the console. Everything is in
# memory and local, each scenario has its own Vault, Leaseway and directory and
# they run in parallel; all are removed in the After hook.
# A typed address is the one input that makes this server open a connection of
# the user's choosing, so the outlines cover malformed hosts and the allow list.
Feature: Console database address

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway has no database address configured
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And I am signed in as "alice"

  Scenario: The address comes from the Vault connection
    Given the Vault knows the database at "cass1.internal,cass2.internal" on port 9142 with TLS on
    And I request credentials for the role "readonly" on the mount "database"
    Then my credential connects to "cass1.internal:9142" as set by "vault"
    When I ask for a console on my credential
    And I open the console
    Then the console prints "HOST=cass1.internal PORT=9142"
    And the console prints "TLS=on"

  Scenario: A user is asked for the address when the Vault will not say
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    Then Leaseway answers with status 201
    And my credential has no known database address
    When I ask for a console on my credential
    Then the response asks for the database address

  Scenario: A typed address is used
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" port 9043 without TLS
    Then Leaseway answers with status 201
    And my credential connects to "db.team.example:9043" as set by "user"
    When I open the console
    Then the console prints "HOST=db.team.example PORT=9043"
    And the console prints "TLS=off"

  Scenario: A typed address replaces the one from the Vault
    Given the Vault knows the database at "cass1.internal" on port 9142 with TLS on
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "other.example" port 9042 without TLS
    And I open the console
    Then the console prints "HOST=other.example PORT=9042"
    And the console prints "TLS=off"

  Scenario Outline: A mistyped address is refused before anything connects
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "<host>" port <port> without TLS
    Then Leaseway answers with status 400

    Examples:
      | host         | port  |
      | bad host     | 9042  |
      | a;b          | 9042  |
      | -leading     | 9042  |
      | db.example   | 70000 |

  Scenario Outline: Only listed hosts can be typed when the server restricts them
    Given Leaseway only lets users type the hosts "*.team.example, 10.0.0.0/8"
    And I am signed in as "alice"
    And the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "<host>" port 9042 without TLS
    Then Leaseway answers with status <status>

    Examples:
      | host             | status |
      | db.team.example  | 201    |
      | 10.1.2.3         | 201    |
      | team.example     | 403    |
      | evil.example.com | 403    |
      | 192.168.1.5      | 403    |

  Scenario: The restriction does not apply to an address the server or Vault chose
    Given Leaseway only lets users type the hosts "*.team.example"
    And I am signed in as "alice"
    And the Vault knows the database at "cass1.internal" on port 9042 with TLS off
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential
    Then Leaseway answers with status 201

  Scenario: The server's own address wins over the Vault connection
    Given Leaseway is configured with the database "cfg.example" on port 9050
    And I am signed in as "alice"
    And the Vault knows the database at "cass1.internal" on port 9142 with TLS on
    And I request credentials for the role "readonly" on the mount "database"
    Then my credential connects to "cfg.example:9050" as set by "cluster"
    When I ask for a console on my credential
    And I open the console
    Then the console prints "HOST=cfg.example PORT=9050"

  Scenario: A user without the CA certificate can skip the certificate check
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" port 9142 with TLS and no certificate check
    Then Leaseway answers with status 201
    And my credential connects without checking the certificate
    When I open the console
    Then the console prints "TLS=on"
    And the console prints "SKIP=on"

  Scenario: TLS without the skip keeps the certificate check
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" port 9142 with TLS
    And I open the console
    Then the console prints "TLS=on"
    And the console prints "SKIP=off"

  Scenario: Skipping the check without TLS makes no sense
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" port 9042 without TLS but no certificate check
    Then Leaseway answers with status 400

  Scenario: A server can forbid skipping the certificate check
    Given Leaseway does not let users skip the certificate check
    And I am signed in as "alice"
    And the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential at "db.team.example" port 9142 with TLS and no certificate check
    Then Leaseway answers with status 403

  Scenario: A PostgreSQL credential is recognised from the Vault connection
    Given the Vault knows the PostgreSQL database at "pg.internal" on port 5433 named "orders" with sslmode "disable"
    And I request credentials for the role "readonly" on the mount "database"
    Then my credential is for the engine "postgres" and the database "orders"
    And my credential connects to "pg.internal:5433" as set by "vault"
    When I ask for a console on my credential
    And I open the console
    Then the console prints "PGHOST=pg.internal PGPORT=5433"
    And the console prints "PGDATABASE=orders PGSSLMODE=disable"
    And the console prints "ARGS=[-w]"
    And the console never prints "-secret"

  Scenario: A PostgreSQL connection that needs TLS verifies the certificate
    Given the Vault knows the PostgreSQL database at "pg.internal" on port 5432 named "orders" with sslmode "verify-full"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential
    And I open the console
    Then the console prints "PGSSLMODE=verify-full"
    And the console prints "ROOT=system"

  Scenario: The server's Cassandra address is not used for a PostgreSQL credential
    Given Leaseway is configured with the database "cass.example" on port 9050
    And I am signed in as "alice"
    And the Vault knows the PostgreSQL database at "pg.internal" on port 5432 named "orders" with sslmode "disable"
    And I request credentials for the role "readonly" on the mount "database"
    Then my credential connects to "pg.internal:5432" as set by "vault"

  Scenario: A connection with a plugin Leaseway has no console for asks the user
    Given the Vault connection uses the unsupported plugin "mongodb-database-plugin"
    And I request credentials for the role "readonly" on the mount "database"
    Then my credential has no known database address

  Scenario: A typed PostgreSQL address is used
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a PostgreSQL console at "pg.team.example" port 5433 on the database "reports" without TLS
    Then Leaseway answers with status 201
    And my credential is for the engine "postgres" and the database "reports"
    When I open the console
    Then the console prints "PGHOST=pg.team.example PGPORT=5433 PGUSER=v_userpass_alice_readonly"
    And the console prints "PGDATABASE=reports PGSSLMODE=disable"

  Scenario: The PostgreSQL port defaults to 5432
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a PostgreSQL console at "pg.team.example" on the database "reports" without giving a port
    And I open the console
    Then the console prints "PGPORT=5432"

  Scenario: PostgreSQL can skip the certificate check
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a PostgreSQL console at "pg.team.example" port 5432 on the database "reports" with TLS and no certificate check
    And I open the console
    Then the console prints "PGSSLMODE=require"

  Scenario Outline: A bad engine or database name is refused
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When <request>
    Then Leaseway answers with status 400

    Examples:
      | request                                                                                              |
      | I ask for a console for the engine "mysql" at "db.example"                                           |
      | I ask for a PostgreSQL console at "pg.example" port 5432 on the database "a b" without TLS           |
      | I ask for a PostgreSQL console at "pg.example" port 5432 on the database "x;drop" without TLS        |

  Scenario: A database name means nothing to Cassandra and is dropped
    Given the Vault does not let users read database connections
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a Cassandra console at "cass.example" with the database "ignored"
    Then my credential is for the engine "cassandra" and the database ""
