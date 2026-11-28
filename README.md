
# Apni Sawari

Auto booking application using Node.js, Express and PostgreSQL.

## Features
- Passenger and Driver registration
- Login system
- Driver can publish rides
- Passenger can search available rides
- Passenger can request bookings
- Driver can accept or reject bookings
- PostgreSQL database

## Deployment on Render

1. Upload all project files to GitHub.
2. Open Render.
3. Choose New + then Blueprint.
4. Connect the Apni-sawari GitHub repository.
5. Apply render.yaml.
6. Wait for deployment.
7. Open the generated website URL.

## Health Check

Open:

/api/health

A successful response should show:

{"ok":true,"database":true}

## Important

This is an MVP starter project. It does not yet include GPS tracking, online payments, OTP verification or live maps.
