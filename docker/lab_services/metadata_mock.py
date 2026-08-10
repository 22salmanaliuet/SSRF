from flask import Flask, jsonify

app = Flask(__name__)


@app.route('/latest/meta-data/')
def meta_root():
    return 'ami-id\nhostname\niam/\ninstance-id\npublic-ipv4\n'


@app.route('/latest/meta-data/iam/security-credentials/')
def iam():
    return 'LabRole\n'


@app.route('/latest/meta-data/iam/security-credentials/LabRole')
def creds():
    return jsonify({
        'Code': 'Success',
        'Type': 'AWS-HMAC',
        'AccessKeyId': 'AKIAIOSFODNN7EXAMPLE',
        'SecretAccessKey': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
        'Token': 'AQoXnyc4lcK4w==',
        'Expiration': '2099-01-01T00:00:00Z'
    })


@app.route('/latest/meta-data/hostname')
def hostname():
    return 'ip-172-20-0-30.us-east-1.compute.internal'


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=80)
