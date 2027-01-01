// =============================================================================
// DevSecOps Pipeline - Secure Notes API
// Required plugins : Pipeline, Docker Pipeline, JUnit, GitHub
// Prerequisites    : Linux agent with Docker usable by the Jenkins user
//                    gzip, base64, curl on the agent (SARIF upload)
//                    Jenkins credential 'github-token' (secret text, security_events: write)
// =============================================================================

// Security gate behaviour:
//   ENFORCE_GATES = true  -> a failed check fails the build
//   ENFORCE_GATES = false -> a failed check marks the build UNSTABLE and continues
def gate(String name, Closure body) {
    if (params.ENFORCE_GATES == null || params.ENFORCE_GATES) {
        body()
    } else {
        catchError(
            buildResult: 'UNSTABLE',
            stageResult: 'UNSTABLE',
            message: "${name}: non-blocking findings (ENFORCE_GATES=false)"
        ) {
            body()
        }
    }
}

pipeline {

    agent any

    // Automatic trigger on GitHub push (needs the GitHub plugin + webhook)
    triggers {
        githubPush()
    }

    parameters {
        booleanParam(
            name: 'ENFORCE_GATES',
            defaultValue: true,
            description: 'true = checks block the build; false = report only (UNSTABLE)'
        )
    }

    options {
        timestamps()
        timeout(time: 20, unit: 'MINUTES')
        disableConcurrentBuilds()
        skipDefaultCheckout(true)
        buildDiscarder(
            logRotator(
                numToKeepStr: '20',
                artifactNumToKeepStr: '10'
            )
        )
    }

    stages {

        // ---------------------------------------------------------------------
        // 1. Checkout + project structure check
        // ---------------------------------------------------------------------
        stage('Checkout') {
            steps {
                checkout scm

                sh '''
                    set -eu

                    echo "Verifying project structure..."
                    test -f requirements.txt
                    test -f requirements-dev.txt
                    test -d app

                    # All reports go here and are archived at the end
                    rm -rf reports
                    mkdir -p reports

                    echo "Project structure verified."
                '''
            }
        }
        stage('Dependency Allow-list') {
            steps {
                sh 'bash scripts/check-deps.sh'
            }
        }

        // ---------------------------------------------------------------------
        // 2. Secret scanning - Gitleaks (fast, so it runs first)
        // ---------------------------------------------------------------------
        stage('Secret Scanning - Gitleaks') {
            agent {
                docker {
                    image 'zricethezav/gitleaks:v8.24.2'
                    reuseNode true
                    args '--entrypoint='
                }
            }
            steps {
                script {
                    gate('Gitleaks') {
                        sh '''
                            set -eu

                            # Avoid git "dubious ownership" error inside the container
                            export HOME=/tmp
                            git config --global --add safe.directory "$PWD"

                            echo "Starting Gitleaks scan (full git history)..."

                            gitleaks detect \
                                --source . \
                                --redact \
                                --report-format json \
                                --report-path reports/gitleaks-report.json \
                                --exit-code 1

                            echo "Gitleaks scan completed: no secrets found."
                        '''
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // 3. SAST - Semgrep
        // ---------------------------------------------------------------------
        stage('SAST - Semgrep') {
            agent {
                docker {
                    image 'semgrep/semgrep:1.185.0'
                    reuseNode true
                    args '--entrypoint='
                }
            }
            steps {
                script {
                    gate('Semgrep') {
                        sh '''
                            set -eu

                            export HOME=/tmp

                            echo "Starting Semgrep SAST scan..."

                            # Findings are printed in the console AND saved as JSON/SARIF.
                            # --error makes the command fail when findings exist.
                            semgrep scan \
                                --config p/python \
                                --config p/owasp-top-ten \
                                --config p/secrets --config .semgrep/custom.yml \
                                --metrics=off \
                                --exclude tests \
                                --exclude .git \
                                --exclude reports \
                                --json-output=reports/semgrep-report.json \
                                --sarif-output=reports/semgrep-report.sarif \
                                --error \
                                .

                            echo "Semgrep scan completed: no findings."
                        '''
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // 4. Tests + coverage - pytest
        // ---------------------------------------------------------------------
        stage('Tests - pytest') {
            agent {
                docker {
                    image 'python:3.12-slim'
                    reuseNode true
                }
            }
            steps {
                script {
                    gate('Tests') {
                        sh '''#!/bin/bash
                            set -euo pipefail

                            export HOME=/tmp
                            export PATH="$PATH:/tmp/.local/bin"
                            export PIP_DISABLE_PIP_VERSION_CHECK=1

                            echo "Installing test dependencies..."
                            pip install --user -q -r requirements-dev.txt coverage

                            echo "Running tests..."
                            coverage run -m pytest -q --junitxml=reports/junit.xml

                            echo "Generating coverage report..."
                            coverage xml -o reports/coverage.xml

                            echo "Checking coverage threshold..."
                            coverage report --fail-under=80
                        '''
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // 5. SCA - known vulnerabilities in Python dependencies (pip-audit)
        // ---------------------------------------------------------------------
        stage('SCA - pip-audit') {
            agent {
                docker {
                    image 'python:3.12-slim'
                    reuseNode true
                }
            }
            steps {
                script {
                    gate('pip-audit') {
                        sh '''#!/bin/bash
                            set -euo pipefail

                            export HOME=/tmp
                            export PATH="$PATH:/tmp/.local/bin"
                            export PIP_DISABLE_PIP_VERSION_CHECK=1

                            pip install --user -q pip-audit

                            echo "Auditing dependencies..."

                            # 1st run: JSON report (never fails)
                            pip-audit -r requirements.txt \
                                --progress-spinner off \
                                -f json -o reports/pip-audit.json || true

                            # 2nd run: readable console output, fails if vulnerable
                            pip-audit -r requirements.txt --progress-spinner off
                        '''
                    }
                }
            }
        }

        // ---------------------------------------------------------------------
        // 6. SBOM (CycloneDX) + vulnerability/misconfiguration scan - Trivy
        // ---------------------------------------------------------------------
        stage('SBOM & Trivy') {
            agent {
                docker {
                    image 'aquasec/trivy:0.58.1'
                    reuseNode true
                    args '--entrypoint='
                }
            }
            steps {
                script {
                    gate('Trivy') {
                        sh '''
                            set -eu

                            export HOME=/tmp
                            export TRIVY_CACHE_DIR=/tmp/trivy-cache

                            echo "Generating SBOM (CycloneDX)..."
                            trivy fs \
                                --skip-dirs reports --skip-dirs .git \
                                --format cyclonedx \
                                --output reports/sbom.cdx.json .

                            echo "JSON report (never fails)..."
                            trivy fs \
                                --skip-dirs reports --skip-dirs .git \
                                --scanners vuln,misconfig \
                                --severity HIGH,CRITICAL --ignore-unfixed \
                                --format json --output reports/trivy-report.json \
                                --exit-code 0 .

                            echo "Console report (fails on HIGH/CRITICAL)..."
                            trivy fs \
                                --skip-dirs reports --skip-dirs .git \
                                --scanners vuln,misconfig \
                                --severity HIGH,CRITICAL --ignore-unfixed \
                                --format table \
                                --exit-code 1 .
                        '''
                    }
                }
            }
        }
        stage('Build Image') {
            steps {
                sh 'docker build -t localhost:5000/notes-api:$BUILD_NUMBER .'
            }
        }

        stage('Image Scan - Trivy') {
            steps {
                script {
                    gate('Image scan') {
                        sh 'docker save -o image.tar localhost:5000/notes-api:$BUILD_NUMBER'
                        docker.image('aquasec/trivy:0.58.1').inside('--entrypoint=') {
                            sh '''
                                export HOME=/tmp
                                trivy image --input image.tar \
                                    --severity HIGH,CRITICAL --ignore-unfixed \
                                    --exit-code 1
                            '''
                        }
                    }
                }
            }
        }

        stage('Push Image') {
            steps {
                sh 'docker push localhost:5000/notes-api:$BUILD_NUMBER'
            }
        }
        stage('Sign Image - Cosign') {
            when { expression { currentBuild.currentResult == 'SUCCESS' } }
            steps {
                withCredentials([
                    file(credentialsId: 'cosign-key', variable: 'KEY_FILE'),
                    file(credentialsId: 'cosign-pub', variable: 'PUB_FILE'),
                    string(credentialsId: 'cosign-password', variable: 'COSIGN_PASSWORD')
                ]) {
                    sh '''
                        export COSIGN_PRIVATE_KEY="$(cat "$KEY_FILE")"
                        export COSIGN_PUBLIC_KEY="$(cat "$PUB_FILE")"
                        IMAGE=$(docker inspect --format='{{index .RepoDigests 0}}' localhost:5000/notes-api:$BUILD_NUMBER)
                        COSIGN="docker run --rm --network host -e COSIGN_PRIVATE_KEY -e COSIGN_PUBLIC_KEY -e COSIGN_PASSWORD ghcr.io/sigstore/cosign/cosign:v2.4.1"

                        $COSIGN sign --yes --tlog-upload=false --key env://COSIGN_PRIVATE_KEY $IMAGE
                        $COSIGN verify --insecure-ignore-tlog=true --key env://COSIGN_PUBLIC_KEY $IMAGE
                    '''
                }
            }
        }
        stage('Deploy') {
            steps {
                withCredentials([file(credentialsId: 'cosign-pub', variable: 'PUB_FILE')]) {
                    sh '''
                        export COSIGN_PUBLIC_KEY="$(cat "$PUB_FILE")"
                        bash scripts/deploy.sh localhost:5000/notes-api:$BUILD_NUMBER
                    '''
                }
            }
        }
        stage('SBOM - Syft') {
            steps {
                sh '''
                    docker run --rm \
                        -v /var/run/docker.sock:/var/run/docker.sock \
                        anchore/syft:v1.18.1 \
                        docker:localhost:5000/notes-api:$BUILD_NUMBER \
                        -o cyclonedx-json > reports/sbom-image.cdx.json
                '''
            }
        }
        stage('Publish SBOM') {
            steps {
                withCredentials([string(credentialsId: 'dtrack-api-key', variable: 'DT_KEY')]) {
                    sh '''
                        curl --fail-with-body -X POST http://172.17.0.1:8082/api/v1/bom \
                            -H "X-Api-Key: $DT_KEY" \
                            -F autoCreate=true \
                            -F projectName=notes-api \
                            -F projectVersion=$BUILD_NUMBER \
                            -F bom=@reports/sbom-image.cdx.json
                    '''
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Reports are always published, even when a gate fails
    // -------------------------------------------------------------------------
    post {
        always {
            junit(
                allowEmptyResults: true,
                testResults: 'reports/junit.xml'
            )

            archiveArtifacts(
                artifacts: 'reports/**',
                allowEmptyArchive: true,
                fingerprint: true
            )

            // Upload Semgrep SARIF to GitHub Code Scanning
            // (no Python needed: only gzip, base64 and curl)
            script {
                if (fileExists('reports/semgrep-report.sarif')) {

                    withCredentials([
                        string(
                            credentialsId: 'github-token',
                            variable: 'GITHUB_TOKEN'
                        )
                    ]) {

                        sh '''
                            set -eu

                            echo "Uploading Semgrep SARIF to GitHub..."

                            COMMIT_SHA=$(git rev-parse HEAD)
                            GIT_REF="refs/heads/my-work"

                            echo "Commit: $COMMIT_SHA"
                            echo "Git reference: $GIT_REF"

                            # Compress and encode SARIF (base64 output is JSON-safe)
                            gzip -c reports/semgrep-report.sarif \
                                | base64 -w0 > /tmp/semgrep-sarif.b64

                            # Build GitHub API payload with printf (printf is a shell
                            # builtin, so a large SARIF does not hit the argument limit)
                            printf '{"commit_sha":"%s","ref":"%s","sarif":"%s","tool_name":"Semgrep"}' \
                                "$COMMIT_SHA" \
                                "$GIT_REF" \
                                "$(cat /tmp/semgrep-sarif.b64)" \
                                > /tmp/sarif-upload.json

                            # Upload to GitHub
                            curl --fail-with-body -sS \
                                -X POST \
                                -H "Accept: application/vnd.github+json" \
                                -H "Authorization: Bearer $GITHUB_TOKEN" \
                                -H "X-GitHub-Api-Version: 2022-11-28" \
                                https://api.github.com/repos/ranimelheni/DevSecOps/code-scanning/sarifs \
                                -d @/tmp/sarif-upload.json

                            echo
                            echo "SARIF upload request completed."

                            rm -f /tmp/semgrep-sarif.b64 /tmp/sarif-upload.json
                        '''
                    }

                } else {
                    echo "SARIF report not found. Upload skipped."
                }
            }
        }

        success {
            echo 'SUCCESS: secrets, SAST, tests, SCA and SBOM/Trivy all passed.'
        }

        unstable {
            echo 'UNSTABLE: at least one check failed but ENFORCE_GATES=false. Review the archived reports.'
        }

        failure {
            echo 'FAILED: a security gate or test blocked the pipeline. See the console output and archived reports.'
        }
    }
}
