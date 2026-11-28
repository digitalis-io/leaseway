# Choosing how to sign in: which methods are offered, LDAP, and the OIDC
# redirect flow. A fake Vault stands in for the server and the test plays the
# browser, including the trip to the identity provider and back. Each scenario
# has its own Vault and Leaseway on random ports, shares nothing and runs in
# parallel; both are stopped in the After hook.
# The OIDC failure cases cover every way the return trip can go wrong, because
# the callback is the one endpoint an attacker can point a victim's browser at.
Feature: Sign-in methods

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway is running

  Scenario: Methods are discovered from Vault and unsupported ones are left out
    Given the Vault shows the auth methods "oidc, ldap:corp, userpass, token, approle"
    When I ask for the sign-in methods
    Then the methods offered are "userpass:userpass, ldap:corp, oidc:oidc"

  Scenario: Plain userpass is offered when Vault hides its auth methods
    Given the Vault shows the auth methods ""
    When I ask for the sign-in methods
    Then the methods offered are "userpass:userpass"

  Scenario: Configured methods replace discovery
    Given Leaseway is configured with the sign-in methods "ldap:corp,oidc"
    When I ask for the sign-in methods
    Then the methods offered are "ldap:corp, oidc:oidc"

  Scenario: An LDAP user signs in
    Given the Vault shows the auth methods "userpass, ldap:corp"
    And the Vault has the user "jdoe" with the password "ldap-secret" on "corp"
    When I sign in with the method "corp" as "jdoe" with the password "ldap-secret"
    Then Leaseway answers with status 200
    And the response names the user "jdoe"

  Scenario Outline: A refused or unknown method gives no session
    Given the Vault shows the auth methods "userpass, ldap:corp, oidc"
    And the Vault has the user "jdoe" with the password "ldap-secret" on "corp"
    When I sign in with the method "<method>" as "<user>" with the password "<password>"
    Then Leaseway answers with status <status>
    And no session cookie is set

    Examples:
      | method   | user       | password    | status |
      | corp     | jdoe | wrong       | 401    |
      | userpass | jdoe | ldap-secret | 401    |
      | nowhere  | alice      | anything    | 400    |
      | oidc     | alice      | anything    | 400    |

  Scenario: Starting an OIDC sign-in sends the browser to the identity provider
    Given the Vault shows the auth methods "userpass, oidc"
    And Leaseway uses the OIDC role "ops"
    When I start an OIDC sign-in with the method "oidc"
    Then Leaseway answers with status 200
    And the response sends the browser to the identity provider
    And the Vault was asked for the role "ops" and the redirect address "https://leaseway.example.com/oidc/callback"
    And the sign-in flow cookie is HttpOnly and SameSite Lax
    And no session cookie is set

  Scenario: Vault giving no sign-in address is explained with the redirect address
    Given the Vault shows the auth methods "userpass, oidc"
    And the Vault gives no sign-in address because it does not accept the role or the redirect address
    When I start an OIDC sign-in with the method "oidc"
    Then Leaseway answers with status 502
    And the error mentions "https://leaseway.example.com/oidc/callback is in its allowed_redirect_uris"
    And the error mentions "pass -oidc-role, or give the mount a default_role"
    And no session cookie is set

  Scenario: The explanation names the role when one is set
    Given the Vault shows the auth methods "userpass, oidc"
    And Leaseway uses the OIDC role "ops"
    And the Vault gives no sign-in address because it does not accept the role or the redirect address
    When I start an OIDC sign-in with the method "oidc"
    Then Leaseway answers with status 502
    And the error mentions "the role ops exists"

  Scenario: A password method cannot start an OIDC sign-in
    Given the Vault shows the auth methods "userpass, oidc"
    When I start an OIDC sign-in with the method "userpass"
    Then Leaseway answers with status 400

  Scenario: Finishing an OIDC sign-in creates a session
    Given the Vault shows the auth methods "userpass, oidc"
    And I start an OIDC sign-in with the method "oidc"
    When the identity provider sends the browser back with the code "good-code"
    Then Leaseway sends the browser to "/"
    And I am signed in as "oidc-jane"
    And the session cookie is HttpOnly and SameSite Strict
    And the Vault received the same nonce when starting and finishing

  Scenario: The user is named from the token when the login response has no name
    Given the Vault shows the auth methods "userpass, oidc"
    And the Vault leaves the user name out of login responses
    And I start an OIDC sign-in with the method "oidc"
    When the identity provider sends the browser back with the code "good-code"
    Then I am signed in as "oidc-jane"

  Scenario Outline: A broken return trip gives no session
    Given the Vault shows the auth methods "userpass, oidc"
    And I start an OIDC sign-in with the method "oidc"
    When <trip>
    Then Leaseway sends the browser to "<where>"
    And I am not signed in

    Examples:
      | trip                                                                                      | where                |
      | the identity provider sends the browser back with the state "forged" and the code "good-code" | /?login_error=state  |
      | the identity provider sends the browser back with the code "bad-code"                        | /?login_error=failed |
      | the identity provider sends the browser back with the error "access_denied"                  | /?login_error=denied |

  Scenario: A return trip from another browser is refused
    Given the Vault shows the auth methods "userpass, oidc"
    And I start an OIDC sign-in with the method "oidc"
    And the browser has lost its sign-in flow cookie
    When the identity provider sends the browser back with the code "good-code"
    Then Leaseway sends the browser to "/?login_error=expired"
    And I am not signed in

  Scenario: A return trip cannot be replayed
    Given the Vault shows the auth methods "userpass, oidc"
    And I start an OIDC sign-in with the method "oidc"
    And I keep a copy of the sign-in flow cookie
    And the identity provider sends the browser back with the code "good-code"
    When the browser presents the copied sign-in flow cookie again
    And the identity provider sends the browser back with the code "good-code"
    Then Leaseway sends the browser to "/?login_error=expired"
