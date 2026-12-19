rule Fallos_de_autenticacion {
    strings:
        $login = "login failed" nocase fullword
        $failure = "failed login" nocase fullword
        $auth = "authentication failed" nocase fullword
        $denied = "authentication failure" nocase fullword
    condition:
        any of them
}
