# Kubernetes consoles. The Vault Kubernetes secrets engine issues a service
# account token for a namespace; the console is a shell with kubectl and k9s,
# pointed at the API server by a kubeconfig in the console's private
# directory. A small script stands in for the shell and reports the
# kubeconfig it was given, so no cluster is needed. Each scenario has its own
# Vault, Leaseway and temporary directory and runs in parallel; the After hook
# closes the console and removes the servers and directory. The bad-request
# outline sends raw bodies because the page never sends them; it proves the
# server checks them before asking Vault.
Feature: Kubernetes consoles

  Background:
    Given a Vault with the user "alice" and the password "alice-dev-password"
    And Leaseway is running
    And the Kubernetes mount "kubernetes" has the role "viewer" for the namespaces "dev, staging"
    And the Kubernetes mount "kubernetes" has the role "dev-only" for the namespaces "dev"

  Scenario: Kubernetes mounts are listed with their type
    Given the Vault has the secret mounts "database:database"
    And I am signed in as "alice"
    When I list the mounts
    Then the mounts listed are "database, kubernetes"
    And the mount "kubernetes" is listed as "kubernetes"
    And the mount "database" is listed as "database"

  Scenario: A token is issued for the namespace the user names
    Given I am signed in as "alice"
    When I request a Kubernetes token for the role "viewer" in the namespace "staging"
    Then Leaseway answers with status 201
    And the response describes a Kubernetes token for "v-alice-viewer" in the namespace "staging"
    And the Vault was asked for the namespace "staging"
    And the Vault was asked for credentials with the token from my sign-in
    And no token has been sent to the browser
    And nothing Leaseway logged contains the token

  Scenario: A role with one namespace needs none from the user
    Given I am signed in as "alice"
    When I request a Kubernetes token for the role "dev-only" without a namespace
    Then Leaseway answers with status 201
    And the response describes a Kubernetes token for "v-alice-dev-only" in the namespace "dev"

  Scenario: The console is a shell pointed at the API server Vault knows
    Given the Vault knows the API server "https://k8s.example:6443"
    And I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    And I have a console ticket
    When I open the console
    Then the console is open
    And the console prints "SERVER=https://k8s.example:6443"
    And the console prints "NAMESPACE=dev"
    And the console prints "ACCOUNT=v-alice-viewer"
    And the console prints "TOKENLEN=17"
    And the console prints "CA=ok"
    And the console prints "SKIP=off"
    And the console prints "MODE=600"
    And the console prints "ARGS=[]"
    And the console never prints "TOKEN_IN_ENV"
    And the console never prints "-secret"

  Scenario: Closing the console revokes the token
    Given the Vault knows the API server "https://k8s.example:6443"
    And I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    And I have a console ticket
    And I open the console
    And the console prints "PID="
    When I close the console
    Then the console program has stopped
    And my credential is gone and revoked

  Scenario: The user names the API server when Vault does not say
    Given I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    When I ask for a console on my credential
    Then Leaseway answers with status 422
    And the error says "Where is the Kubernetes API server? Enter its host and port."
    When I ask for a console on my credential at "api.k8s.internal" port 6443 with TLS and no certificate check
    Then the response holds a console ticket
    When I open the console
    Then the console prints "SERVER=https://api.k8s.internal:6443"
    And the console prints "SKIP=on"
    And the console prints "CA=none"

  Scenario: A Kubernetes cluster in the clusters file is matched by mount
    Given Leaseway has this clusters file:
      """
      clusters:
        - name: prod-k8s
          engine: kubernetes
          address: 10.0.0.20
          match: {mount: kubernetes}
          tls:
            verify: false
      """
    And I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    And I have a console ticket
    When I open the console
    Then the console prints "SERVER=https://10.0.0.20:6443"
    And the console prints "SKIP=on"

  Scenario: A database credential cannot use a Kubernetes cluster
    Given Leaseway has this clusters file:
      """
      clusters:
        - name: prod-k8s
          engine: kubernetes
          address: 10.0.0.20:6443
      """
    And the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential in the cluster "prod-k8s"
    Then Leaseway answers with status 400
    And the error says "The cluster prod-k8s does not take this kind of credential."

  Scenario: A database credential cannot open a Kubernetes console
    Given the Vault has the secret mounts "database:database"
    And the database mount "database" has the roles "readonly"
    And I am signed in as "alice"
    And I request credentials for the role "readonly" on the mount "database"
    When I ask for a console on my credential for the engine "kubernetes" at "api.k8s.internal" port 6443
    Then Leaseway answers with status 400
    And the error says "Database credentials only open a database console."

  Scenario: A Kubernetes credential cannot open a database console
    Given I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    When I ask for a console on my credential for the engine "postgres" at "db.example" port 5432
    Then Leaseway answers with status 400
    And the error says "A Kubernetes credential only opens a Kubernetes console."

  Scenario: A Kubernetes console is refused when consoles are not kept apart
    Given Kubernetes consoles are not allowed to share the server's user
    And I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    When I ask for a console on my credential for the engine "kubernetes" at "k8s.example" port 6443
    Then Leaseway answers with status 503
    And the error says "Kubernetes consoles are off: this server does not keep consoles apart from each other. Ask an administrator to set console-uid-base."

  Scenario: A Kubernetes console takes no client certificate
    Given the Vault knows the API server "https://k8s.example:6443"
    And I am signed in as "alice"
    And I request a Kubernetes token for the role "viewer" in the namespace "dev"
    When I ask for a console on my credential with a Vault client certificate
    Then Leaseway answers with status 400
    And the error says "A Kubernetes console signs in with its token, not a client certificate."

  Scenario Outline: Vault refusals are explained
    Given the Vault refuses credentials for the role "locked"
    And I am signed in as "alice"
    When I request a Kubernetes token for the role "<role>" in the namespace "<namespace>"
    Then Leaseway answers with status <status>
    And the error says "<message>"

    Examples:
      | role    | namespace | status | message                                                                                              |
      | locked  | dev       | 403    | Your policy does not allow reading kubernetes/creds/locked.                                          |
      | missing | dev       | 404    | There is no role missing on kubernetes.                                                              |
      | viewer  | prod      | 400    | Vault refused: kubernetes_namespace 'prod' is not present in role's allowed_kubernetes_namespaces or does not match role's label selector allowed_kubernetes_namespace_selector. |

  Scenario: A role with several namespaces needs one from the user
    Given I am signed in as "alice"
    When I request a Kubernetes token for the role "viewer" without a namespace
    Then Leaseway answers with status 400
    And the error says "The role viewer allows more than one namespace. Enter the namespace to work in."

  Scenario Outline: Bad requests never reach Vault
    Given I am signed in as "alice"
    When I request credentials for the role "viewer" on the mount "kubernetes" with the body '<body>'
    Then Leaseway answers with status 400
    And the error says "<message>"
    And the Vault was not asked for a Kubernetes token

    Examples:
      | body                                              | message                                                  |
      | {"type":"kubernetes","namespace":"Not_Valid"}     | That is not a valid namespace name.                      |
      | {"type":"kubernetes","namespace":"../default"}    | That is not a valid namespace name.                      |
      | {"type":"redis"}                                  | The type must be database or kubernetes.                 |
      | {"type":"database","namespace":"dev"}             | A namespace only applies to Kubernetes credentials.      |
      | not json                                          | Send a JSON body with type and namespace, or no body.    |
