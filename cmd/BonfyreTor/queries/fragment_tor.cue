package typedqueries

// Tor service registry: named onion services with their daemon dir,
// service id, hostname and backend target. No private key material is
// ever stored here; persistent keys are supplied from operator files at
// serve time.
queries: [
  {name:"tor_service_add",store:"owner_ddl",mode:"write",columns:0,sql:"INSERT INTO tor_services(name,dir,service_id,hostname,target,created_at) VALUES (?1,?2,?3,?4,?5,?6)",params:[{name:"param_1",type:"text"},{name:"param_2",type:"text"},{name:"param_3",type:"text"},{name:"param_4",type:"text"},{name:"param_5",type:"text"},{name:"param_6",type:"text"}]} ,
  {name:"tor_service_get",store:"owner_ddl",mode:"read",columns:6,sql:"SELECT name,dir,service_id,hostname,target,created_at FROM tor_services WHERE name = ?1",params:[{name:"param_1",type:"text"}]} ,
  {name:"tor_services",store:"owner_ddl",mode:"read",columns:5,sql:"SELECT name,service_id,hostname,target,created_at FROM tor_services ORDER BY name ASC",params:[]} ,
  {name:"tor_service_remove",store:"owner_ddl",mode:"write",columns:0,sql:"DELETE FROM tor_services WHERE name = ?1",params:[{name:"param_1",type:"text"}]} ,
  {name:"tor_auth_add",store:"owner_ddl",mode:"write",columns:0,sql:"INSERT INTO tor_auth(service,person,pubkey_b64,created_at) VALUES (?1,?2,?3,?4)",params:[{name:"param_1",type:"text"},{name:"param_2",type:"text"},{name:"param_3",type:"text"},{name:"param_4",type:"text"}]} ,
  {name:"tor_auth_list",store:"owner_ddl",mode:"read",columns:3,sql:"SELECT person,pubkey_b64,created_at FROM tor_auth WHERE service = ?1 ORDER BY person ASC",params:[{name:"param_1",type:"text"}]} ,
  {name:"tor_auth_remove",store:"owner_ddl",mode:"write",columns:0,sql:"DELETE FROM tor_auth WHERE service = ?1 AND person = ?2",params:[{name:"param_1",type:"text"},{name:"param_2",type:"text"}]} ,
  {name:"tor_auth_remove_service",store:"owner_ddl",mode:"write",columns:0,sql:"DELETE FROM tor_auth WHERE service = ?1",params:[{name:"param_1",type:"text"}]} ,
]
