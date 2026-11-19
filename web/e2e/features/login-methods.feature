# Choosing how to sign in. The mock backend offers userpass, an LDAP mount
# called "corp" and single sign-on, and plays the identity provider by
# approving at once. Each scenario has its own browser context and session, so
# they run in parallel; sign-in registers a sign-out in the cleanup hook.
# The method choice is remembered in the browser, which is why the reload
# scenario can check it without signing in.
# Failed single sign-on lands on the page with a reason in the address; the
# outline checks each reason has its own message and an unknown one still gets
# a sensible one.
Feature: Sign-in methods

  Background:
    Given the sign-in page is open

  Scenario: Every method the server offers can be chosen
    Then the sign-in page offers the methods "userpass, corp, oidc"

  Scenario: An LDAP user signs in
    When I choose the sign-in method "corp"
    And I sign in as "jdoe" with password "ldap-secret"
    Then the header shows the user "jdoe"

  Scenario: An LDAP password is not accepted by userpass
    When I try to sign in as "jdoe" with password "ldap-secret"
    Then the sign-in page shows "Wrong username or password."
    And I am not signed in

  Scenario: Single sign-on needs no password
    When I choose the sign-in method "oidc"
    Then the password fields are hidden
    When I continue with single sign-on
    Then the header shows the user "oidc-jane"

  Scenario: The chosen method is remembered
    When I choose the sign-in method "corp"
    And I reload the page
    Then the sign-in method "corp" is selected

  Scenario Outline: A failed single sign-on explains why
    When I arrive from a failed single sign-on with the reason "<reason>"
    Then the sign-in page shows "<message>"

    Examples:
      | reason  | message                                                                  |
      | expired | The sign-in took too long or was started in another browser. Try again.  |
      | state   | The sign-in could not be verified. Try again.                            |
      | denied  | Your identity provider refused the sign-in.                              |
      | strange | Sign-in failed. Try again or use another method.                         |
