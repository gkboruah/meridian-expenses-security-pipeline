const request = require('supertest');
const app = require('../server');

describe('Test 2 - Profile Security', () => {
  test('Staff cannot change their role to admin', async () => {
    const agent = request.agent(app);
    await agent.post('/login')
      .type('form')
      .send({
        username: 'rsmith',
        password: 'letmein'
      });
    const response = await agent.post('/profile')
      .send({
        name: 'Rob Smith',
        role: 'admin'
      });
    const user = app.locals.db.prepare(
      'SELECT role FROM users WHERE username = ?'
    ).get('rsmith');
    expect(user.role).toBe('staff');
  });
});
