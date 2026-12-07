# Startup configuration rules.
# Read-only: scenarios build a configuration in memory and persist nothing,
# so no teardown is needed. They share no state and may run in parallel.
# The refusal outline targets the listen address because it is the only
# setting with a security rule attached.
Feature: Startup configuration

  Scenario: Default configuration listens on loopback
    When I start with no settings
    Then the service is accepted
    And the service listens on loopback

  Scenario Outline: Listen address and TLS
    When I start listening on "<address>" <tls>
    Then the service is <outcome>

    Examples:
      | address          | tls         | outcome  |
      | 127.0.0.1:8080   | without TLS | accepted |
      | [::1]:8080       | without TLS | accepted |
      | localhost:8080   | without TLS | accepted |
      | 0.0.0.0:8080     | without TLS | refused  |
      | :8080            | without TLS | refused  |
      | 192.168.1.10:80  | without TLS | refused  |
      | example.com:8080 | without TLS | refused  |
      | 0.0.0.0:8443     | with TLS    | accepted |
      | no-port          | with TLS    | refused  |

  Scenario: A certificate without a key is refused
    When I start with a TLS certificate but no key
    Then the service is refused

  Scenario: The environment sets the listen address and a flag overrides it
    Given the environment sets the listen address to "127.0.0.1:9000"
    When I start with the flag listen "127.0.0.1:9100"
    Then the service listens on "127.0.0.1:9100"

  Scenario Outline: The Vault address must be an http or https URL
    When I start with the Vault address "<address>"
    Then the service is <outcome>

    Examples:
      | address                 | outcome  |
      | http://127.0.0.1:8200   | accepted |
      | https://vault.example.com | accepted |
      | vault.example.com:8200  | refused  |
      | ftp://vault.example.com | refused  |
      | http://                 | refused  |

  Scenario Outline: Session timeouts must be positive durations
    When I start with the session idle time "<idle>" and maximum lifetime "<max>"
    Then the service is <outcome>

    Examples:
      | idle | max | outcome  |
      | 30m  | 8h  | accepted |
      | 0s   | 8h  | refused  |
      | 30m  | -1h | refused  |
      | soon | 8h  | refused  |

  Scenario Outline: Console users come from a range clear of system users
    When I start with console users from "<base>" for "<count>"
    Then the service is <outcome>

    Examples:
      | base  | count | outcome  |
      | 0     | 1000  | accepted |
      | 20000 | 1000  | accepted |
      | 20000 | 1     | accepted |
      | 999   | 10    | refused  |
      | 20000 | 0     | refused  |
      | -5    | 10    | refused  |
      | many  | 10    | refused  |

  Scenario Outline: The console idle time is a duration, and zero turns it off
    When I start with the console idle time "<idle>"
    Then the service is <outcome>

    Examples:
      | idle | outcome  |
      | 15m  | accepted |
      | 0    | accepted |
      | -5m  | refused  |
      | soon | refused  |

  Scenario Outline: Sign-in methods in the settings
    When I start with the sign-in methods "<methods>"
    Then the service is <outcome>

    Examples:
      | methods              | outcome  |
      | userpass,ldap,oidc   | accepted |
      | ldap:corp, oidc:sso  | accepted |
      |                      | accepted |
      | radius               | refused  |
      | userpass,userpass    | refused  |
      | ldap:../secret       | refused  |

  Scenario Outline: The public address
    When I start with the public address "<address>"
    Then the service is <outcome>

    Examples:
      | address                       | outcome  |
      | https://leaseway.example.com  | accepted |
      | http://localhost:5173         | accepted |
      | leaseway.example.com          | refused  |
      | https://example.com/app       | refused  |

  Scenario Outline: The database address settings
    When I start with the database host "<host>" and port "<port>"
    Then the service is <outcome>

    Examples:
      | host        | port  | outcome  |
      |             | 9042  | accepted |
      | db.example  | 9042  | accepted |
      | 10.0.0.5    | 9142  | accepted |
      | bad host    | 9042  | refused  |
      | db.example  | 0     | refused  |
      | db.example  | 70000 | refused  |
      |             | 0     | refused  |

  Scenario Outline: Hosts a user may type
    When I start with the allowed hosts "<hosts>"
    Then the service is <outcome>

    Examples:
      | hosts                         | outcome  |
      |                               | accepted |
      | db.example, *.team.example    | accepted |
      | 10.0.0.0/8,192.168.1.5        | accepted |
      | bad host                      | refused  |

  Scenario: A clusters file that cannot be read is refused
    When I start with the clusters file "/nonexistent/clusters.yaml"
    Then the service is refused

  Scenario Outline: A clusters file is checked
    When I start with a clusters file containing "<content>"
    Then the service is <outcome>

    Examples:
      | content                                                                                   | outcome  |
      | clusters:\n  - {name: a, engine: cassandra, address: h}\n                                 | accepted |
      | clusters:\n  - {name: a, engine: cassandra, address: h}\n  - {name: a, engine: cassandra, address: g}\n | refused  |
      | clusters:\n  - {name: a, engine: mysql, address: h}\n                                      | refused  |
      | clusters:\n  - {name: a, engine: cassandra, address: h, tls: {ca_file: /x}}\n              | refused  |
      | clusters:\n  - {name: a, engine: cassandra, adres: h}\n                                    | refused  |

  Scenario: The single-cluster flags and a cluster called default cannot both be used
    When I start with the database host "h" and a clusters file defining "default"
    Then the service is refused
