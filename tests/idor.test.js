const request = require('supertest');
const app = require('../server');

describe('Test 1 - IDOR', () => {
  let rob;
  let jane;
  beforeAll(async () => {
    jane = request.agent(app);
    rob = request.agent(app);
    await rob.post('/login')
      .type('form')
      .send({
        username: 'rsmith',
        password: 'letmein'
      });
    await jane.post('/login')
      .type('form')
      .send({
        username: 'jdoe',
        password: 'password1'
      });
  });
  test('Rob can access his own expense claim', async () => {
    const response = await rob.get('/claim/3');
    expect(response.status).toBe(200);
  });
  test('Jane can access her own expense claim', async () => {
    const response = await jane.get('/claim/1');
    expect(response.status).toBe(200);
  });
  test('Rob cannot access Janes expense claim', async () => {
    const response = await rob.get('/claim/1');
    expect([403, 404]).toContain(response.status);
    expect(response.text).not.toContain('Jane Doe');
  });
});