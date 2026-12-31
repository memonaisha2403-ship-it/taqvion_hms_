import test from 'node:test';
import assert from 'node:assert/strict';
import {
  api,
  clearDbCache,
  createMemoryStorageAdapter,
  getDb,
  resetDbToSeed,
  setStorageAdapter,
} from '../src/api';
import { persistDb } from '../src/api/store';
import { ForbiddenError } from '../src/types/common';

function setupFreshDb() {
  setStorageAdapter(createMemoryStorageAdapter());
  clearDbCache();
  return resetDbToSeed();
}

function nextWeekdayDate(targetDayNum: number): string {
  const d = new Date();
  d.setDate(d.getDate() + 1);
  while (d.getDay() !== targetDayNum) {
    d.setDate(d.getDate() + 1);
  }
  return d.toISOString().slice(0, 10);
}

test('Telemedicine doctor isolation: second doctor never sees first doctor KPIs, alerts, or sessions', () => {
  setupFreshDb();
  const recSession = api.auth.login('reception@arogyacare.in', 'demo123');
  const doc1Session = api.auth.login('doctor@arogyacare.in', 'demo123');
  const doc2Session = api.auth.login('rohan.mehta@arogyacare.in', 'demo123');
  const monday = nextWeekdayDate(1);

  const slots = api.telemedicine.getAvailableSlots(recSession, doc1Session.userId, monday);
  const firstSlot = slots.find((s) => s.available);
  assert.ok(firstSlot, 'Expected an available slot for Dr. Kavita');

  const booked = api.telemedicine.bookTeleconsultation(recSession, {
    patientId: 'pat-arogya-1',
    doctorId: doc1Session.userId,
    scheduledDate: monday,
    slotTime: firstSlot.time,
    chiefComplaint: 'Doctor isolation check',
  });

  // Booking notification must target the assigned doctor, not the receptionist
  const db = getDb();
  const notif = db.teleconsultNotifications.find((n) => n.teleconsultId === booked.id);
  assert.ok(notif, 'Expected pre-call notification for booked teleconsultation');
  assert.equal(notif.recipientUserId, doc1Session.userId);
  assert.notEqual(notif.recipientUserId, recSession.userId);

  // Assigned doctor sees the session, its KPI count, and its alert
  const doc1Ws = api.telemedicine.getWorkspaceData(doc1Session);
  assert.ok(doc1Ws.sessions.some((s) => s.id === booked.id));
  assert.ok(doc1Ws.notifications.some((n) => n.teleconsultId === booked.id));
  assert.equal(doc1Ws.reports.totalSessions, doc1Ws.sessions.length);

  // Another doctor in the same hospital must NOT see Dr. Kavita's session, alert, or KPI count
  const doc2Ws = api.telemedicine.getWorkspaceData(doc2Session);
  assert.ok(!doc2Ws.sessions.some((s) => s.id === booked.id));
  assert.ok(!doc2Ws.notifications.some((n) => n.teleconsultId === booked.id));
  assert.equal(doc2Ws.reports.totalSessions, doc2Ws.sessions.length);

  const doc2Reports = api.telemedicine.getTelemedicineReports(doc2Session);
  assert.equal(doc2Reports.totalSessions, doc2Ws.sessions.length);
});

test('Waiting Room doctor isolation & normalized portal mobile matching', () => {
  setupFreshDb();
  const recSession = api.auth.login('reception@arogyacare.in', 'demo123');
  const doc1Session = api.auth.login('doctor@arogyacare.in', 'demo123');
  const doc2Session = api.auth.login('rohan.mehta@arogyacare.in', 'demo123');
  const targetDate = nextWeekdayDate(2);

  const added = api.waitingRoom.addPatientToQueue(recSession, {
    patientId: 'pat-arogya-1',
    doctorId: doc1Session.userId,
    appointmentDate: targetDate,
    slotTime: '11:30',
    appointmentType: 'teleconsultation',
    chiefComplaint: 'Waiting room isolation test',
    autoCheckIn: true,
  });

  // Dr. Kavita sees her waiting patient
  const doc1Ov = api.waitingRoom.getOverview(doc1Session, targetDate);
  assert.ok(doc1Ov.entries.some((e) => e.appointmentId === added.appointment.id));

  // Dr. Rohan does NOT see Dr. Kavita's waiting patient and cannot mutate its status
  const doc2Ov = api.waitingRoom.getOverview(doc2Session, targetDate);
  assert.ok(!doc2Ov.entries.some((e) => e.appointmentId === added.appointment.id));
  assert.ok(doc2Ov.doctors.every((d) => d.doctorId === doc2Session.userId));
  assert.throws(
    () => api.waitingRoom.updateQueueStatus(doc2Session, added.appointment.id, 'in_consultation'),
    ForbiddenError
  );

  // Patient portal matches even if mobile format differs (+91 vs 10 digits)
  const db = getDb();
  const pat = db.patients.find((p) => p.id === 'pat-arogya-1');
  assert.ok(pat);
  pat.mobile = `+91 ${pat.mobile.replace(/\D+/g, '').slice(-10)}`;
  persistDb(db);
  const req = api.patientPortal.requestDemoOtp('9825099001');
  const portalSession = api.patientPortal.verifyDemoOtpLogin('9825099001', req.demoOtpCode);
  const portalOv = api.waitingRoom.getOverview(portalSession, targetDate);
  assert.ok(portalOv.entries.some((e) => e.appointmentId === added.appointment.id));
});

test('IPD and Nursing dashboards handle missing legacy arrays gracefully', () => {
  setupFreshDb();
  const nurseSession = api.auth.login('nurse@arogyacare.in', 'demo123');
  const db = getDb();
  const firstAdm = db.ipdAdmissions.find((a) => a.tenantId === nurseSession.tenantId && a.deletedAt === null);
  assert.ok(firstAdm, 'Expected at least one seeded IPD admission');

  // Simulate partial/legacy synced DB missing optional arrays
  const mutable = db as unknown as Record<string, unknown>;
  delete mutable.nursingNotes;
  delete mutable.nursingTasks;
  delete mutable.hrRosterShifts;
  delete mutable.nursingRiskAssessments;
  delete mutable.sbarHandovers;
  delete mutable.bedTransfers;
  persistDb(db);

  const wardDash = api.nursing.getWardDashboard(nurseSession);
  assert.ok(Array.isArray(wardDash.nursingNotes));
  assert.ok(Array.isArray(wardDash.nursingTasks));
  assert.ok(Array.isArray(wardDash.nursingStaff));

  const bedBoard = api.ipd.getBedBoard(nurseSession);
  assert.ok(Array.isArray(bedBoard.transfers));

  const detail = api.ipd.getAdmissionDetail(nurseSession, firstAdm.id);
  assert.ok(Array.isArray(detail.riskAssessments));
  assert.ok(Array.isArray(detail.sbarHandovers));
});
