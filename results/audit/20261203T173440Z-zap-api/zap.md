# ZAP Scanning Report

ZAP by [Checkmarx](https://checkmarx.com/).


## Summary of Alerts

| Risk Level | Number of Alerts |
| --- | --- |
| High | 0 |
| Medium | 0 |
| Low | 3 |
| Informational | 4 |




## Insights

| Level | Reason | Site | Description | Statistic |
| --- | --- | --- | --- | --- |
| Medium | Exceeded High | http://host.docker.internal:8080 | Percentage of responses with status code 4xx | 99 % |
| Low | Warning |  | ZAP warnings logged - see the zap.log file for details | 45    |
| Info | Informational | http://host.docker.internal:8080 | Percentage of responses with status code 2xx | 4 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with content type application/json | 1 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with content type application/problem+json | 93 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with content type text/html | 5 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with method DELETE | 5 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with method GET | 45 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with method PATCH | 5 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with method POST | 40 % |
| Info | Informational | http://host.docker.internal:8080 | Percentage of endpoints with method PUT | 2 % |
| Info | Informational | http://host.docker.internal:8080 | Count of total endpoints | 206    |
| Info | Informational | http://host.docker.internal:8080 | Percentage of slow responses | 1 % |







## Alerts

| Name | Risk Level | Number of Instances |
| --- | --- | --- |
| Cross-Origin-Resource-Policy Header Missing or Invalid | Low | 2 |
| Server Leaks Version Information via "Server" HTTP Response Header Field | Low | Systemic |
| Unexpected Content-Type was returned | Low | 12 |
| A Client Error response code was returned by the server | Informational | 201 |
| Authentication Request Identified | Informational | 1 |
| Information Disclosure - Sensitive Information in URL | Informational | 3 |
| Non-Storable Content | Informational | Systemic |




## Alert Detail



### [ Cross-Origin-Resource-Policy Header Missing or Invalid ](https://www.zaproxy.org/docs/alerts/90004/)



##### Low (Medium)

### Description

Cross-Origin-Resource-Policy header is an opt-in header designed to counter side-channels attacks like Spectre. Resource should be specifically set as shareable amongst different origins.

* URL: http://host.docker.internal:8080/api/health
  * Node Name: `http://host.docker.internal:8080/api/health`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/openapi.json
  * Node Name: `http://host.docker.internal:8080/api/openapi.json`
  * Method: `GET`
  * Parameter: `Cross-Origin-Resource-Policy`
  * Attack: ``
  * Evidence: ``
  * Other Info: ``


Instances: 2

### Solution

Ensure that the application/web server sets the Cross-Origin-Resource-Policy header appropriately, and that it sets the Cross-Origin-Resource-Policy header to 'same-origin' for all web pages.
'same-site' is considered as less secured and should be avoided.
If resources must be shared, set the header to 'cross-origin'.
If possible, ensure that the end user uses a standards-compliant and modern web browser that supports the Cross-Origin-Resource-Policy header (https://caniuse.com/mdn-http_headers_cross-origin-resource-policy).

### Reference


* [ https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy ](https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Cross-Origin-Embedder-Policy)


#### CWE Id: [ 693 ](https://cwe.mitre.org/data/definitions/693.html)


#### WASC Id: 14

#### Source ID: 3

### [ Server Leaks Version Information via "Server" HTTP Response Header Field ](https://www.zaproxy.org/docs/alerts/10036/)



##### Low (High)

### Description

The web/application server is leaking version information via the "Server" HTTP response header. Access to such information may facilitate attackers identifying other vulnerabilities your web/application server is subject to.

* URL: http://host.docker.internal:8080/api/announcements/announcement_id
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `nginx/1.31.10`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/managed%3Fcursor=&limit=50&include_archived=false
  * Node Name: `http://host.docker.internal:8080/api/announcements/managed (cursor,include_archived,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `nginx/1.31.10`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/openapi.json
  * Node Name: `http://host.docker.internal:8080/api/openapi.json`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `nginx/1.31.10`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/archive
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/archive`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `nginx/1.31.10`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/approve
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/approve`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `nginx/1.31.10`
  * Other Info: ``

Instances: Systemic


### Solution

Ensure that your web server, application server, load balancer, etc. is configured to suppress the "Server" header or provide generic details.

### Reference


* [ https://httpd.apache.org/docs/current/mod/core.html#servertokens ](https://httpd.apache.org/docs/current/mod/core.html#servertokens)
* [ https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10) ](https://learn.microsoft.com/en-us/previous-versions/msp-n-p/ff648552(v=pandp.10))
* [ https://www.troyhunt.com/shhh-dont-let-your-response-headers/ ](https://www.troyhunt.com/shhh-dont-let-your-response-headers/)


#### CWE Id: [ 497 ](https://cwe.mitre.org/data/definitions/497.html)


#### WASC Id: 13

#### Source ID: 3

### [ Unexpected Content-Type was returned ](https://www.zaproxy.org/docs/alerts/100001/)



##### Low (High)

### Description

A Content-Type of text/html was returned by the server.
This is not one of the types expected to be returned by an API.
Raised by the 'Alert on Unexpected Content Types' script

* URL: http://host.docker.internal:8080
  * Node Name: `http://host.docker.internal:8080`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/
  * Node Name: `http://host.docker.internal:8080/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/5327960763600335183
  * Node Name: `http://host.docker.internal:8080/5327960763600335183`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api
  * Node Name: `http://host.docker.internal:8080/api`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/pages/sign-in.html
  * Node Name: `http://host.docker.internal:8080/pages/sign-in.html`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/computeMetadata/v1/
  * Node Name: `http://host.docker.internal:8080/computeMetadata/v1/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/latest/meta-data/
  * Node Name: `http://host.docker.internal:8080/latest/meta-data/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/metadata/instance
  * Node Name: `http://host.docker.internal:8080/metadata/instance`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/metadata/v1
  * Node Name: `http://host.docker.internal:8080/metadata/v1`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/opc/v1/instance/
  * Node Name: `http://host.docker.internal:8080/opc/v1/instance/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/opc/v2/instance/
  * Node Name: `http://host.docker.internal:8080/opc/v2/instance/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``
* URL: http://host.docker.internal:8080/openstack/latest/meta_data.json
  * Node Name: `http://host.docker.internal:8080/openstack/latest/meta_data.json`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `text/html`
  * Other Info: ``


Instances: 12

### Solution



### Reference




#### Source ID: 4

### [ A Client Error response code was returned by the server ](https://www.zaproxy.org/docs/alerts/100000/)



##### Informational (High)

### Description

A response code of 401 was returned by the server.
This may indicate that the application is failing to handle unexpected input correctly.
Raised by the 'Alert on HTTP Response Code Error' script

* URL: http://host.docker.internal:8080/api/role-assignments/assignment_id
  * Node Name: `http://host.docker.internal:8080/api/role-assignments/assignment_id`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/role-assignments/assignment_id/
  * Node Name: `http://host.docker.internal:8080/api/role-assignments/assignment_id/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions
  * Node Name: `http://host.docker.internal:8080/api/sessions`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/
  * Node Name: `http://host.docker.internal:8080/api/sessions/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/current
  * Node Name: `http://host.docker.internal:8080/api/sessions/current`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/current/
  * Node Name: `http://host.docker.internal:8080/api/sessions/current/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/members/user_id
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/members/user_id`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/members/user_id/
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/members/user_id/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/sessions
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/sessions`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/sessions/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/sessions/`
  * Method: `DELETE`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/5327960763600335183
  * Node Name: `http://host.docker.internal:8080/5327960763600335183`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/
  * Node Name: `http://host.docker.internal:8080/api/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/529640816538174914
  * Node Name: `http://host.docker.internal:8080/api/529640816538174914`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements
  * Node Name: `http://host.docker.internal:8080/api/announcements`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements%3Fcursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/announcements (cursor,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/6710083590941726109
  * Node Name: `http://host.docker.internal:8080/api/announcements/6710083590941726109`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/8464216409619214727
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/8464216409619214727`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/actuator/health
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/actuator/health`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/reads%3Fcursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/reads (cursor,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/audiences
  * Node Name: `http://host.docker.internal:8080/api/announcements/audiences`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/managed%3Fcursor=&limit=50&include_archived=false
  * Node Name: `http://host.docker.internal:8080/api/announcements/managed (cursor,include_archived,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests
  * Node Name: `http://host.docker.internal:8080/api/approval-requests`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests%3Fview=mine&limit=50
  * Node Name: `http://host.docker.internal:8080/api/approval-requests (limit,view)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/1836680691857537922
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/1836680691857537922`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/129030826536610077
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/129030826536610077`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/audit
  * Node Name: `http://host.docker.internal:8080/api/audit`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/audit/
  * Node Name: `http://host.docker.internal:8080/api/audit/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/audit/8716920472291795615
  * Node Name: `http://host.docker.internal:8080/api/audit/8716920472291795615`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments
  * Node Name: `http://host.docker.internal:8080/api/departments`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments%3Fcursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/departments (cursor,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/8266303532874320897
  * Node Name: `http://host.docker.internal:8080/api/departments/8266303532874320897`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/3248511073041671556
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/3248511073041671556`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/settings
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/settings`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/settings/4616651548529935047
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/settings/4616651548529935047`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/mine
  * Node Name: `http://host.docker.internal:8080/api/departments/mine`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/me
  * Node Name: `http://host.docker.internal:8080/api/me`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/me/
  * Node Name: `http://host.docker.internal:8080/api/me/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/me/6982650424288383485
  * Node Name: `http://host.docker.internal:8080/api/me/6982650424288383485`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners
  * Node Name: `http://host.docker.internal:8080/api/owners`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/3323226372338616675
  * Node Name: `http://host.docker.internal:8080/api/owners/3323226372338616675`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/user_id
  * Node Name: `http://host.docker.internal:8080/api/owners/user_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/user_id/
  * Node Name: `http://host.docker.internal:8080/api/owners/user_id/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/user_id/4498603939592666775
  * Node Name: `http://host.docker.internal:8080/api/owners/user_id/4498603939592666775`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/password-links
  * Node Name: `http://host.docker.internal:8080/api/password-links`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/password-links/
  * Node Name: `http://host.docker.internal:8080/api/password-links/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/password-links/4990083968957224768
  * Node Name: `http://host.docker.internal:8080/api/password-links/4990083968957224768`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/permissions
  * Node Name: `http://host.docker.internal:8080/api/permissions`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines%3Fuser_id=user_id&include_ended=false
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines (include_ended,user_id)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/4780291070446696188
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/4780291070446696188`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/line_id
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/line_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/line_id/
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/line_id/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/line_id/1887054627637518202
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/line_id/1887054627637518202`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/role-assignments
  * Node Name: `http://host.docker.internal:8080/api/role-assignments`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/role-assignments%3Fuser_id=user_id
  * Node Name: `http://host.docker.internal:8080/api/role-assignments (user_id)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/role-assignments/5410575572192027377
  * Node Name: `http://host.docker.internal:8080/api/role-assignments/5410575572192027377`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles
  * Node Name: `http://host.docker.internal:8080/api/roles`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/509820138675969037
  * Node Name: `http://host.docker.internal:8080/api/roles/509820138675969037`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/role_id
  * Node Name: `http://host.docker.internal:8080/api/roles/role_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/role_id/2165494874569122806
  * Node Name: `http://host.docker.internal:8080/api/roles/role_id/2165494874569122806`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/security-events
  * Node Name: `http://host.docker.internal:8080/api/security-events`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/security-events%3Fkind=&user_id=&from=&to=&cursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/security-events (cursor,from,kind,limit,to,user_id)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/security-events/5141270445132061531
  * Node Name: `http://host.docker.internal:8080/api/security-events/5141270445132061531`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/security-events/summary
  * Node Name: `http://host.docker.internal:8080/api/security-events/summary`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions
  * Node Name: `http://host.docker.internal:8080/api/sessions`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/9023115486584794521
  * Node Name: `http://host.docker.internal:8080/api/sessions/9023115486584794521`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/current
  * Node Name: `http://host.docker.internal:8080/api/sessions/current`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/current/537939804906075480
  * Node Name: `http://host.docker.internal:8080/api/sessions/current/537939804906075480`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts
  * Node Name: `http://host.docker.internal:8080/api/shifts`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts%3Ffrom=from&to=to&department_id=&mine=false&cursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/shifts (cursor,department_id,from,limit,mine,to)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/4502319551744667472
  * Node Name: `http://host.docker.internal:8080/api/shifts/4502319551744667472`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id/8642604151980734672
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id/8642604151980734672`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams
  * Node Name: `http://host.docker.internal:8080/api/teams`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams%3Fdepartment_id=&cursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/teams (cursor,department_id,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/2315614928297808420
  * Node Name: `http://host.docker.internal:8080/api/teams/2315614928297808420`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/7352094961380338633
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/7352094961380338633`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/members
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/members`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/members/3749201484907903845
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/members/3749201484907903845`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests%3Fmine=false&status=&employee_id=&from=&to=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests (employee_id,from,limit,mine,status,to)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/4953706428216129132
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/4953706428216129132`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/offerable
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/offerable`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/837021214027469833
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/837021214027469833`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers/`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers/1368203316258156371
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers/1368203316258156371`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `405`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/waiting%3Flimit=50
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/waiting (limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users
  * Node Name: `http://host.docker.internal:8080/api/users`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users%3Fdepartment_id=&cursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/users (cursor,department_id,limit)`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/728288859659580191
  * Node Name: `http://host.docker.internal:8080/api/users/728288859659580191`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id
  * Node Name: `http://host.docker.internal:8080/api/users/user_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `401`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/8594570384210943057
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/8594570384210943057`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id ()({title,body})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/ ()({title,body})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id ()({"name":ZAP,"timezone":"John Doe"})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/ ()({"name":ZAP,"timezone":"John Doe"})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/role_id
  * Node Name: `http://host.docker.internal:8080/api/roles/role_id ()({"name":ZAP,"permissions":["John Doe"]})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/role_id/
  * Node Name: `http://host.docker.internal:8080/api/roles/role_id/ ()({"name":ZAP,"permissions":["John Doe"]})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id ()({starts_at,ends_at,details,notes,event_name,event_description})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id/
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id/ ()({starts_at,ends_at,details,notes,event_name,event_description})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id ()({name})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/ ()({name})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id
  * Node Name: `http://host.docker.internal:8080/api/users/user_id ()({"display_name":"John Doe","email":zaproxy@example.com,"department_id":"John Doe"})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/ ()({"display_name":"John Doe","email":zaproxy@example.com,"department_id":"John Doe"})`
  * Method: `PATCH`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements
  * Node Name: `http://host.docker.internal:8080/api/announcements ()({audience_type,department_id,team_id,title,body})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/
  * Node Name: `http://host.docker.internal:8080/api/announcements/ ()({audience_type,department_id,team_id,title,body})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/archive
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/archive`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/archive/
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/archive/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/read
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/read`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/read/
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/read/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/approve
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/approve`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/approve/
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/approve/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/cancel
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/cancel`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/cancel/
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/cancel/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/deny
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/deny`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/deny/
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/deny/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/audit/verify
  * Node Name: `http://host.docker.internal:8080/api/audit/verify`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/audit/verify/
  * Node Name: `http://host.docker.internal:8080/api/audit/verify/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments
  * Node Name: `http://host.docker.internal:8080/api/departments ()({name,timezone})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/
  * Node Name: `http://host.docker.internal:8080/api/departments/ ()({name,timezone})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/archive
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/archive`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/archive/
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/archive/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners
  * Node Name: `http://host.docker.internal:8080/api/owners ()({user_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/
  * Node Name: `http://host.docker.internal:8080/api/owners/ ()({user_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/user_id/remove
  * Node Name: `http://host.docker.internal:8080/api/owners/user_id/remove`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/owners/user_id/remove/
  * Node Name: `http://host.docker.internal:8080/api/owners/user_id/remove/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/password-links/redeem
  * Node Name: `http://host.docker.internal:8080/api/password-links/redeem ()({token,new_password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/password-links/redeem/
  * Node Name: `http://host.docker.internal:8080/api/password-links/redeem/ ()({token,new_password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines ()({manager_id,employee_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/ ()({manager_id,employee_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/line_id/end
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/line_id/end`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/reporting-lines/line_id/end/
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines/line_id/end/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/role-assignments
  * Node Name: `http://host.docker.internal:8080/api/role-assignments ()({user_id,role_id,scope_type,scope_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/role-assignments/
  * Node Name: `http://host.docker.internal:8080/api/role-assignments/ ()({user_id,role_id,scope_type,scope_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles
  * Node Name: `http://host.docker.internal:8080/api/roles ()({name,permissions:[]})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/
  * Node Name: `http://host.docker.internal:8080/api/roles/ ()({name,permissions:[]})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/role_id/archive
  * Node Name: `http://host.docker.internal:8080/api/roles/role_id/archive`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/roles/role_id/archive/
  * Node Name: `http://host.docker.internal:8080/api/roles/role_id/archive/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions
  * Node Name: `http://host.docker.internal:8080/api/sessions ()({email,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/
  * Node Name: `http://host.docker.internal:8080/api/sessions/ ()({email,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/current/reauth
  * Node Name: `http://host.docker.internal:8080/api/sessions/current/reauth ()({password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sessions/current/reauth/
  * Node Name: `http://host.docker.internal:8080/api/sessions/current/reauth/ ()({password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts
  * Node Name: `http://host.docker.internal:8080/api/shifts ()({department_id,employee_id,starts_at,ends_at,details,notes,event_name,event_description})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/
  * Node Name: `http://host.docker.internal:8080/api/shifts/ ()({department_id,employee_id,starts_at,ends_at,details,notes,event_name,event_description})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/batch
  * Node Name: `http://host.docker.internal:8080/api/shifts/batch ()({John Doe})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/batch/
  * Node Name: `http://host.docker.internal:8080/api/shifts/batch/ ()({John Doe})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id/assign
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id/assign ()({employee_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id/assign/
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id/assign/ ()({employee_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id/cancel
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id/cancel`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/shifts/shift_id/cancel/
  * Node Name: `http://host.docker.internal:8080/api/shifts/shift_id/cancel/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sign-up
  * Node Name: `http://host.docker.internal:8080/api/sign-up ()({company_name,timezone,display_name,email,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/sign-up/
  * Node Name: `http://host.docker.internal:8080/api/sign-up/ ()({company_name,timezone,display_name,email,password})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams
  * Node Name: `http://host.docker.internal:8080/api/teams ()({department_id,name})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/
  * Node Name: `http://host.docker.internal:8080/api/teams/ ()({department_id,name})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/archive
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/archive`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/archive/
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/archive/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/members
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/members ()({user_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/teams/team_id/members/
  * Node Name: `http://host.docker.internal:8080/api/teams/team_id/members/ ()({user_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests ()({first_day,last_day,reason,offer_coverage})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/ ()({first_day,last_day,reason,offer_coverage})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/approve
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/approve ()({John Doe})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/approve/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/approve/ ()({John Doe})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/cancel
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/cancel`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/cancel/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/cancel/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/deny
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/deny ()({John Doe})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/deny/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/deny/ ()({John Doe})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/send-up
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/send-up`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/send-up/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/send-up/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users
  * Node Name: `http://host.docker.internal:8080/api/users ()({display_name,email,department_id,manager_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/
  * Node Name: `http://host.docker.internal:8080/api/users/ ()({display_name,email,department_id,manager_id})`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/deactivate
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/deactivate`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/deactivate/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/deactivate/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/reactivate
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/reactivate`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/reactivate/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/reactivate/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/reset-link
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/reset-link`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/reset-link/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/reset-link/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/setup-link
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/setup-link`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/setup-link/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/setup-link/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/unlock
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/unlock`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/users/user_id/unlock/
  * Node Name: `http://host.docker.internal:8080/api/users/user_id/unlock/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/computeMetadata/v1/
  * Node Name: `http://host.docker.internal:8080/computeMetadata/v1/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/latest/meta-data/
  * Node Name: `http://host.docker.internal:8080/latest/meta-data/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/metadata/instance
  * Node Name: `http://host.docker.internal:8080/metadata/instance`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/metadata/v1
  * Node Name: `http://host.docker.internal:8080/metadata/v1`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/opc/v1/instance/
  * Node Name: `http://host.docker.internal:8080/opc/v1/instance/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/opc/v2/instance/
  * Node Name: `http://host.docker.internal:8080/opc/v2/instance/`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/openstack/latest/meta_data.json
  * Node Name: `http://host.docker.internal:8080/openstack/latest/meta_data.json`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `404`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/settings/key
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/settings/key ()({value})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/departments/department_id/settings/key/
  * Node Name: `http://host.docker.internal:8080/api/departments/department_id/settings/key/ ()({value})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/me/password
  * Node Name: `http://host.docker.internal:8080/api/me/password ()({current_password,new_password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/me/password/
  * Node Name: `http://host.docker.internal:8080/api/me/password/ ()({current_password,new_password})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id ()({answer,swap_shift_id})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id/
  * Node Name: `http://host.docker.internal:8080/api/time-off-requests/request_id/offers/shift_id/ ()({answer,swap_shift_id})`
  * Method: `PUT`
  * Parameter: ``
  * Attack: ``
  * Evidence: `403`
  * Other Info: ``


Instances: 201

### Solution



### Reference



#### CWE Id: [ 388 ](https://cwe.mitre.org/data/definitions/388.html)


#### WASC Id: 20

#### Source ID: 4

### [ Authentication Request Identified ](https://www.zaproxy.org/docs/alerts/10111/)



##### Informational (Low)

### Description

The given request has been identified as an authentication request. The 'Other Info' field contains a set of key=value lines which identify any relevant fields. If the request is in a context which has an Authentication Method set to "Auto-Detect" then this rule will change the authentication to match the request identified.

* URL: http://host.docker.internal:8080/api/sessions
  * Node Name: `http://host.docker.internal:8080/api/sessions ()({email,password})`
  * Method: `POST`
  * Parameter: `email`
  * Attack: ``
  * Evidence: `password`
  * Other Info: `userParam=email
userValue=zaproxy@example.com
passwordParam=password`


Instances: 1

### Solution

This is an informational alert rather than a vulnerability and so there is nothing to fix.

### Reference


* [ https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/ ](https://www.zaproxy.org/docs/desktop/addons/authentication-helper/auth-req-id/)



#### Source ID: 3

### [ Information Disclosure - Sensitive Information in URL ](https://www.zaproxy.org/docs/alerts/10024/)



##### Informational (Medium)

### Description

The request appeared to contain sensitive information leaked in the URL. This can violate PCI and most organizational compliance policies. You can configure the list of strings for this check to add or remove values specific to your environment.

* URL: http://host.docker.internal:8080/api/reporting-lines%3Fuser_id=user_id&include_ended=false
  * Node Name: `http://host.docker.internal:8080/api/reporting-lines (include_ended,user_id)`
  * Method: `GET`
  * Parameter: `user_id`
  * Attack: ``
  * Evidence: `user_id`
  * Other Info: `The URL contains potentially sensitive information. The following string was found via the pattern: user
user_id`
* URL: http://host.docker.internal:8080/api/role-assignments%3Fuser_id=user_id
  * Node Name: `http://host.docker.internal:8080/api/role-assignments (user_id)`
  * Method: `GET`
  * Parameter: `user_id`
  * Attack: ``
  * Evidence: `user_id`
  * Other Info: `The URL contains potentially sensitive information. The following string was found via the pattern: user
user_id`
* URL: http://host.docker.internal:8080/api/security-events%3Fkind=&user_id=&from=&to=&cursor=&limit=50
  * Node Name: `http://host.docker.internal:8080/api/security-events (cursor,from,kind,limit,to,user_id)`
  * Method: `GET`
  * Parameter: `user_id`
  * Attack: ``
  * Evidence: `user_id`
  * Other Info: `The URL contains potentially sensitive information. The following string was found via the pattern: user
user_id`


Instances: 3

### Solution

Do not pass sensitive information in URIs.

### Reference



#### CWE Id: [ 598 ](https://cwe.mitre.org/data/definitions/598.html)


#### WASC Id: 13

#### Source ID: 3

### [ Non-Storable Content ](https://www.zaproxy.org/docs/alerts/10049/)



##### Informational (Medium)

### Description

The response contents are not storable by caching components such as proxy servers. If the response does not contain sensitive, personal or user-specific information, it may benefit from being stored and cached, to improve performance.

* URL: http://host.docker.internal:8080/api/approval-requests/request_id
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/openapi.json
  * Node Name: `http://host.docker.internal:8080/api/openapi.json`
  * Method: `GET`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/archive
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/archive`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/announcements/announcement_id/read
  * Node Name: `http://host.docker.internal:8080/api/announcements/announcement_id/read`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``
* URL: http://host.docker.internal:8080/api/approval-requests/request_id/approve
  * Node Name: `http://host.docker.internal:8080/api/approval-requests/request_id/approve`
  * Method: `POST`
  * Parameter: ``
  * Attack: ``
  * Evidence: `no-store`
  * Other Info: ``

Instances: Systemic


### Solution

The content may be marked as storable by ensuring that the following conditions are satisfied:
The request method must be understood by the cache and defined as being cacheable ("GET", "HEAD", and "POST" are currently defined as cacheable)
The response status code must be understood by the cache (one of the 1XX, 2XX, 3XX, 4XX, or 5XX response classes are generally understood)
The "no-store" cache directive must not appear in the request or response header fields
For caching by "shared" caches such as "proxy" caches, the "private" response directive must not appear in the response
For caching by "shared" caches such as "proxy" caches, the "Authorization" header field must not appear in the request, unless the response explicitly allows it (using one of the "must-revalidate", "public", or "s-maxage" Cache-Control response directives)
In addition to the conditions above, at least one of the following conditions must also be satisfied by the response:
It must contain an "Expires" header field
It must contain a "max-age" response directive
For "shared" caches such as "proxy" caches, it must contain a "s-maxage" response directive
It must contain a "Cache Control Extension" that allows it to be cached
It must have a status code that is defined as cacheable by default (200, 203, 204, 206, 300, 301, 404, 405, 410, 414, 501).

### Reference


* [ https://datatracker.ietf.org/doc/html/rfc7234 ](https://datatracker.ietf.org/doc/html/rfc7234)
* [ https://datatracker.ietf.org/doc/html/rfc7231 ](https://datatracker.ietf.org/doc/html/rfc7231)
* [ https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html ](https://www.w3.org/Protocols/rfc2616/rfc2616-sec13.html)


#### CWE Id: [ 524 ](https://cwe.mitre.org/data/definitions/524.html)


#### WASC Id: 13

#### Source ID: 3


