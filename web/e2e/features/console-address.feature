# Where the console connects. The mock backend knows the address behind the
# "readonly" role (as OpenBao would, if the user may read the connection) but
# not the one behind "reports" on the "locked" mount, which makes the page ask.
# Each scenario has its own session and runs in parallel; sign-in registers a
# sign-out in the cleanup hook, which also ends consoles and credentials.
# The outline covers each check the page makes before sending an address, so a
# typo costs no request.
Feature: Database address for the console

  Background:
    Given I am signed in as "alice"

  Scenario: A known address is shown and used
    Given I have credentials for role "readonly"
    Then the credential shows the address "cassandra.internal:9042"
    When I open a console
    Then the console prompt appears

  Scenario: The page asks for the address when it is not known
    When I type the role "reports" for the mount "locked"
    Then the credential shows that its database address is not known
    When I open a console
    Then the page asks for the database address
    When I enter the database address "db.team.example" port "9043"
    Then the console prompt appears
    And the credential shows the address "db.team.example:9043"

  Scenario: A known address can be changed
    Given I have credentials for role "readonly"
    When I choose to change the database address
    And I enter the database address "other.example" port "9042"
    Then the console prompt appears
    And the credential shows the address "other.example:9042"

  Scenario Outline: A mistyped address is caught before anything is sent
    When I type the role "reports" for the mount "locked"
    And I open a console
    And I enter the database address "<host>" port "<port>"
    Then the address form shows "<message>"
    And no console is open

    Examples:
      | host     | port  | message                                  |
      |          | 9042  | Enter the database host.                 |
      | bad host | 9042  | Enter a host name or IP address.         |
      | db.local | 70000 | Enter a port between 1 and 65535.        |
      | db.local | abc   | Enter a port between 1 and 65535.        |

  Scenario: Skipping the certificate check needs TLS and is shown on the card
    When I type the role "reports" for the mount "locked"
    And I open a console
    Then the skip certificate check option is disabled
    When I tick "Use TLS" in the address form
    Then the skip certificate check option is enabled
    When I tick "Skip the certificate check" in the address form
    And I enter the database address "db.team.example" port "9142"
    Then the console prompt appears
    And the credential shows the address "db.team.example:9142 (TLS, certificate not checked)"

  Scenario: The address form has its own button, not a second "Open console"
    When I type the role "reports" for the mount "locked"
    And I open a console
    Then the page shows one button labelled "Open console"
    And the page shows one button labelled "Connect"

  Scenario: A PostgreSQL console needs a database and has its own port
    When I type the role "reports" for the mount "locked"
    And I open a console
    And I choose the kind of database "PostgreSQL"
    Then the address form asks for a database name
    And the port in the address form is "5432"
    When I enter the database address "pg.team.example" with the database "orders"
    Then the PostgreSQL console prompt appears
    And the credential shows the address "pg.team.example:5432 · orders"
    And the credential is shown as "PostgreSQL"

  Scenario: Cassandra needs no database name
    When I type the role "reports" for the mount "locked"
    And I open a console
    Then the address form does not ask for a database name

  Scenario: A mistyped database name is caught before anything is sent
    When I type the role "reports" for the mount "locked"
    And I open a console
    And I choose the kind of database "PostgreSQL"
    And I enter the database address "pg.team.example" with the database "a b"
    Then the address form shows "Database names use letters, digits and . _ $ - only."
    And no console is open

  Scenario: The address form offers the configured clusters
    When I type the role "reports" for the mount "locked"
    And I open a console
    Then the cluster list offers "prod-cassandra, staging-cassandra"

  Scenario: A configured cluster can be chosen instead of typing an address
    When I type the role "reports" for the mount "locked"
    And I open a console
    And I choose the cluster "staging-cassandra"
    And I connect to the chosen cluster
    Then the console prompt appears
    And the credential shows the address "staging-cassandra · stg.internal:9042"

  Scenario: Nothing chosen is caught before anything is sent
    When I type the role "reports" for the mount "locked"
    And I open a console
    And I connect without choosing anything
    Then the address form shows "Choose a cluster or enter an address."
    And no console is open

  Scenario: The cluster of a known credential can be changed
    Given I have credentials for role "readonly"
    When I choose to change the database address
    And I choose the cluster "prod-cassandra"
    And I connect to the chosen cluster
    Then the console prompt appears
    And the credential shows the address "prod-cassandra · 10.0.0.10:9042 (TLS)"
