# Client certificates in the address form. The mock backend offers three
# clusters: "staging-cassandra" whose administrator supplies the certificate
# from a Vault secret, "byo-cassandra" which asks the user to upload one, and
# the plain "prod-cassandra"; and it allows uploads. Files used for uploads are
# small stand-ins under e2e/fixtures; the mock only checks they look like PEM.
# Each scenario has its own session and runs in parallel; sign-in registers a
# sign-out in the cleanup hook. The private key is the thing to watch, so the
# upload scenario checks it is cleared from the form once sent.
Feature: Client certificates for the console

  Background:
    Given I am signed in as "alice"
    And I have typed the role "reports" for the mount "locked"
    And I open a console

  Scenario: A client certificate needs TLS
    When I choose the cluster "Other address…"
    Then the client certificate choice is disabled
    When I tick "Use TLS" in the address form
    Then the client certificate choice is enabled

  Scenario: A certificate can come from a Vault secret
    When I choose the cluster "Other address…"
    And I tick "Use TLS" in the address form
    And I choose the client certificate source "From a Vault secret"
    And I enter the secret path "team/cassandra"
    And I enter the database address "db.team.example" port "9142"
    Then the console prompt appears
    And the credential shows the client certificate "from a Vault secret"

  Scenario: A certificate can be issued by Vault
    When I choose the cluster "Other address…"
    And I tick "Use TLS" in the address form
    And I choose the client certificate source "Issued by Vault"
    And I enter the certificate role "cassandra-client"
    And I enter the database address "db.team.example" port "9142"
    Then the console prompt appears
    And the credential shows the client certificate "issued by Vault"

  Scenario Outline: A client certificate that is not fully described is caught before anything is sent
    When I choose the cluster "Other address…"
    And I tick "Use TLS" in the address form
    And I choose the client certificate source "<source>"
    And I enter the database address "db.team.example" port "9142"
    Then the address form shows "<message>"
    And no console is open

    Examples:
      | source              | message                                                            |
      | From a Vault secret | Enter the mount and path of the secret that holds the certificate. |
      | Issued by Vault     | Enter the PKI mount and role that issue the certificate.           |
      | Upload a certificate | Choose the client certificate and its private key.                |

  Scenario: A certificate can be uploaded and is cleared from the page once sent
    When I choose the cluster "Other address…"
    And I tick "Use TLS" in the address form
    And I choose the client certificate source "Upload a certificate"
    And I choose the certificate files "client.pem" and "client.key"
    And I enter the database address "db.team.example" port "9142"
    Then the console prompt appears
    And the credential shows the client certificate "uploaded"
    And no certificate file is left chosen in the form

  Scenario: A cluster whose administrator supplies the certificate shows where it comes from
    When I choose the cluster "staging-cassandra"
    Then the page does not ask for a certificate upload
    When I connect to the chosen cluster
    Then the console prompt appears
    And the credential shows the client certificate "from a Vault secret"

  Scenario: A cluster that asks the user for a certificate shows the upload fields
    When I choose the cluster "byo-cassandra"
    Then the page asks for a certificate upload
    When I connect to the chosen cluster
    Then the address form shows "Choose the client certificate and its private key."
    And no console is open
    When I choose the certificate files "client.pem" and "client.key"
    And I connect to the chosen cluster
    Then the console prompt appears
    And the credential shows the client certificate "uploaded"

  Scenario: A cluster without a client certificate shows nothing about one
    When I choose the cluster "prod-cassandra"
    And I connect to the chosen cluster
    Then the console prompt appears
    And the credential shows no client certificate
