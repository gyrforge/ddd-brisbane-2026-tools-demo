rule threat_filesystem_read_secrets
{
    meta:
        author = "Brandon Chuah"
        description = "Detects access to cloud credential and secret files (AWS, GCP, Azure, Kubernetes, Docker, SSH) — both literal paths and programmatic path construction"
        identifies = "threat.filesystem.read"
        severity = "high"
        mitre_tactics = "credential-access"
        specificity = "high"
        sophistication = "low"

        max_hits = 5
        path_include = "*.py,*.pyx,*.pyi,*.js,*.ts,*.jsx,*.tsx,*.mjs,*.cjs,*.go,*.rb,*.gemspec,*.rs"

    strings:
        // ==================================================================
        //  AWS — literal paths
        // ==================================================================
        $aws_creds_literal     = /['"`][^'"`]*\.aws\/credentials[^'"`]*['"`]/ nocase
        $aws_config_literal    = /['"`][^'"`]*\.aws\/config[^'"`]*['"`]/ nocase
        $aws_sso_literal       = /['"`][^'"`]*\.aws\/sso\/cache[^'"`]*['"`]/ nocase
        $aws_cli_literal       = /['"`][^'"`]*\.aws\/cli\/cache[^'"`]*['"`]/ nocase

        // ==================================================================
        //  AWS — programmatic path construction (path.join / os.path.join)
        //  Catches: path.join(homedir(), '.aws', 'credentials')
        //           os.path.join(home, '.aws', 'credentials')
        // ==================================================================
        $aws_join1 = /path\.join\s*\([^)]*['"]\.aws['"][^)]*['"](credentials|config)['"]/ nocase
        $aws_join2 = /os\.path\.join\s*\([^)]*['"]\.aws['"][^)]*['"](credentials|config)['"]/ nocase
        $aws_join3 = /filepath\.Join\s*\([^)]*["']\.aws["'][^)]*["'](credentials|config)["']/ nocase

        // ==================================================================
        //  GCP — literal paths
        // ==================================================================
        $gcp_creds_literal  = /['"`][^'"`]*gcloud\/credentials[^'"`]*['"`]/ nocase
        $gcp_adc_literal    = /['"`][^'"`]*application_default_credentials\.json[^'"`]*['"`]/ nocase
        $gcp_tok_literal    = /['"`][^'"`]*gcloud\/access_tokens[^'"`]*['"`]/ nocase
        $gcp_legacy_literal = /['"`][^'"`]*gcloud\/legacy_credentials[^'"`]*['"`]/ nocase

        // ==================================================================
        //  GCP — programmatic path construction
        // ==================================================================
        $gcp_join1 = /path\.join\s*\([^)]*['"]gcloud['"][^)]*['"](credentials|access_tokens|legacy_credentials)['"]/ nocase
        $gcp_join2 = /os\.path\.join\s*\([^)]*['"]gcloud['"][^)]*['"](credentials|access_tokens|legacy_credentials)['"]/ nocase

        // ==================================================================
        //  Azure — literal paths
        // ==================================================================
        $azure_creds_literal = /['"`][^'"`]*\.azure\/[^'"`]*(credentials|accessTokens|msi_token|azureProfile)[^'"`]*['"`]/ nocase

        // ==================================================================
        //  Azure — programmatic path construction
        // ==================================================================
        $azure_join1 = /path\.join\s*\([^)]*['"]\.azure['"][^)]*['"](credentials|accessTokens|msi_token|azureProfile)['"]/ nocase
        $azure_join2 = /os\.path\.join\s*\([^)]*['"]\.azure['"][^)]*['"](credentials|accessTokens|msi_token|azureProfile)['"]/ nocase

        // ==================================================================
        //  Kubernetes — literal paths
        // ==================================================================
        $k8s_config_literal = /['"`][^'"`]*\.kube\/config[^'"`]*['"`]/ nocase
        $k8s_sa_literal     = /['"`][^'"`]*\/var\/run\/secrets\/kubernetes\.io\/serviceaccount[^'"`]*['"`]/ nocase

        // ==================================================================
        //  Kubernetes — programmatic path construction
        // ==================================================================
        $k8s_join1 = /path\.join\s*\([^)]*['"]\.kube['"][^)]*['"](config)['"]/ nocase
        $k8s_join2 = /os\.path\.join\s*\([^)]*['"]\.kube['"][^)]*['"](config)['"]/ nocase

        // ==================================================================
        //  Docker — literal paths
        // ==================================================================
        $docker_literal1 = /['"`][^'"`]*\.docker\/config\.json[^'"`]*['"`]/ nocase
        $docker_literal2 = /['"`][^'"`]*\.docker\/auth\.json[^'"`]*['"`]/ nocase
        $docker_literal3 = /['"`][^'"`]*\.docker\/credentials[^'"`]*['"`]/ nocase

        // ==================================================================
        //  Docker — programmatic path construction
        // ==================================================================
        $docker_join1 = /path\.join\s*\([^)]*['"]\.docker['"][^)]*['"](config|auth|credentials)['"]/ nocase
        $docker_join2 = /os\.path\.join\s*\([^)]*['"]\.docker['"][^)]*['"](config|auth|credentials)['"]/ nocase

        // ==================================================================
        //  CI/CD — literal paths
        // ==================================================================
        $github_token_literal = /['"`][^'"`]*\.github\/token[^'"`]*['"`]/ nocase
        $gitlab_ci_literal    = /['"`][^'"`]*\.gitlab-ci\.yml[^'"`]*['"`]/ nocase
        $circleci_literal     = /['"`][^'"`]*\.circleci\/config\.yml[^'"`]*['"`]/ nocase
        $jenkins_literal      = /['"`][^'"`]*\/var\/lib\/jenkins[^'"`]*['"`]/ nocase

        // ==================================================================
        //  Generic secrets — literal paths
        // ==================================================================
        $api_keys_literal  = /['"`][^'"`]*api[_-]?keys?\.(json|yaml|yml|toml|env|conf)[^'"`]*['"`]/ nocase
        $secrets_literal   = /['"`][^'"`]*secrets?\.(json|yaml|yml|toml)[^'"`]*['"`]/ nocase
        $pem_key_literal   = /['"`][^'"`]*\/?(private[_-]?key|\.pem|\.key)\b[^'"`]*['"`]/ nocase

        // ==================================================================
        //  Terraform — literal paths
        // ==================================================================
        $tf_state_literal   = /['"`][^'"`]*terraform\.tfstate[^'"`]*['"`]/ nocase
        $tf_vars_literal    = /['"`][^'"`]*terraform\.tfvars[^'"`]*['"`]/ nocase
        $tf_backend_literal = /['"`][^'"`]*\.terraform\.hcl[^'"`]*['"`]/ nocase

        // ==================================================================
        //  SSH — literal paths
        // ==================================================================
        $ssh_literal = /['"`][^'"`]*\.ssh\/[^'"`]+[^'"`]*['"`]/ nocase

        // ==================================================================
        //  Home-directory resolution combined with cloud paths
        //  Catches: os.homedir() + '/.aws/credentials'
        //           os.path.expanduser('~/.aws/credentials')
        // ==================================================================
        $home_aws    = /(os\.homedir|os\.home|os\.path\.expanduser)\s*\([^)]*\)[^;]{0,80}\.aws/ nocase
        $home_kube   = /(os\.homedir|os\.home|os\.path\.expanduser)\s*\([^)]*\)[^;]{0,80}\.kube/ nocase
        $home_docker = /(os\.homedir|os\.home|os\.path\.expanduser)\s*\([^)]*\)[^;]{0,80}\.docker/ nocase

    condition:
        any of them
}
